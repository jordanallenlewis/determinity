#!/usr/bin/env python3
"""model-gateway: Bedrock model traffic for agent containers, with the AWS credential held only here.

Claude Code inside an agent container runs with
  CLAUDE_CODE_USE_BEDROCK=1  CLAUDE_CODE_SKIP_BEDROCK_AUTH=1  AWS_REGION=<region>
  ANTHROPIC_BEDROCK_BASE_URL=http://<this gateway>:8791
  ANTHROPIC_CUSTOM_HEADERS="X-Determinity-Token: <the agent's gateway token>"
and sends unsigned Bedrock Runtime requests here. For each request the gateway checks, in order:

  kill switch file absent -> path is POST /model/<id>/invoke or /model/<id>/invoke-with-response-stream
  -> identity (token, source address, or both) -> body size -> the agent may use that model and the model maps to a
  configured Bedrock model id / inference profile / ARN -> body is a JSON object with max_tokens (over the ceiling:
  clamped or refused) -> the agent's daily token and request budget

then builds a new request from scratch (only Content-Type and Accept survive from the agent's request; every
Authorization, x-amz-* and token header is dropped), signs it with AWS SigV4 (service "bedrock", the pinned region)
or a Bedrock API key, and forwards it over HTTPS to bedrock-runtime.<region>.amazonaws.com (or the configured
endpoint). The answer streams back unbuffered; a copy of the event stream is decoded only to read the token usage.

Every request, allowed or refused, is one hash-chained audit event (lib/audit.py) with the agent, the model id in
the path, the mapped model, status, latency, byte counts and token counts. Prompt and response content is never
logged; MODEL_GATEWAY_AUDIT_BODY_SHA256=1 (or "audit_body_sha256": true) records the request body's sha256.

  GET /healthz   {"ok": true}, no auth
  --check        validate config, tokens, credentials and modes; exit 0 clean, 1 on errors
  --mock-upstream  answer like Bedrock without contacting AWS (tests, and an end-to-end check with no AWS access)
  --hash-token   read a token on stdin, print the line for the tokens file

Refusals are JSON {"message": "...", "error": "refused", "reason": "..."} with an x-amzn-ErrorType header, so
Claude Code shows the reason. Policy refusals (kill switch, model, budget) use limits.refusal_status, 400 by default:
Claude Code 2.1.x retries a 401/403 from Bedrock for about three minutes and reports it as an AWS credential
problem, while a 400 fails the turn within seconds with the gateway's message (see README, verification).
An unknown or missing token is still 401.
"""
import argparse
import configparser
import hashlib
import hmac
import http.client
import importlib.util
import ipaddress
import json
import os
import re
import ssl
import stat
import struct
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.realpath(__file__))


def _module_dir():
    for d in (HERE, os.path.join(os.environ.get("DETERMINITY_LIB") or "", "model-gateway"),
              "/usr/local/lib/determinity/model-gateway"):
        if d and os.path.isfile(os.path.join(d, "mg_sigv4.py")):
            return d
    return HERE


MODDIR = _module_dir()
if MODDIR not in sys.path:
    sys.path.insert(0, MODDIR)  # python3 -I does not add the script's directory

import mg_eventstream  # noqa: E402
import mg_sigv4  # noqa: E402

VERSION = "0.3.0-dev"
ENV = os.environ.get
ROUTE = re.compile(r"/model/([^/?#]{1,512})/(invoke|invoke-with-response-stream)")
PATH_MODEL_RE = re.compile(r"[A-Za-z0-9._:/+@-]{1,512}")
MAPPED_RE = re.compile(r"[A-Za-z0-9._:/-]{1,512}")
ARN_RE = re.compile(r"arn:aws(-[a-z]+)*:bedrock:[a-z0-9-]+:\d{12}:[a-z-]+/[A-Za-z0-9._:/-]+")
REGION_RE = re.compile(r"[a-z]{2}(-[a-z]+)+-\d{1,2}")
GEO_PREFIX = re.compile(r"^(us|eu|apac|jp|au|ca|us-gov|global)\.")
SESSION_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
AGENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
TOKEN_HEADER = "X-Determinity-Token"
STREAM_TYPE = "application/vnd.amazon.eventstream"
ACCEPTS = ("application/json", STREAM_TYPE, "*/*")
RESPONSE_HEADERS = ("content-type", "x-amzn-requestid", "x-amzn-errortype", "x-amzn-bedrock-content-type",
                    "x-amzn-bedrock-input-token-count", "x-amzn-bedrock-output-token-count",
                    "x-amzn-bedrock-invocation-latency", "x-amzn-bedrock-performanceconfig-latency",
                    "x-amzn-bedrock-cache-read-input-token-count", "x-amzn-bedrock-cache-write-input-token-count")
MAX_RESPONSE = 64 * 1024 * 1024
LIMIT_DEFAULTS = {"max_body_bytes": 8 * 1024 * 1024, "max_tokens": 32000, "max_tokens_mode": "clamp",
                  "timeout": 600, "unparsed_request_tokens": None, "refusal_status": 400}
ERROR_TYPES = {400: "ValidationException", 401: "UnrecognizedClientException", 403: "AccessDeniedException",
               404: "ResourceNotFoundException", 405: "ValidationException", 411: "ValidationException",
               413: "ValidationException", 502: "ServiceUnavailableException", 503: "ServiceUnavailableException"}


class Refuse(Exception):
    def __init__(self, status, reason, decision="refuse"):
        Exception.__init__(self, reason)
        self.status, self.reason, self.decision = status, reason, decision


class ConfigError(ValueError):
    pass


# ---------------------------------------------------------------- config

def _is_loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def normalize_model(model_id):
    """The name an operator would write for a Claude Code model id: region prefix and "anthropic." removed
    ("us.anthropic.claude-sonnet-5-5" -> "claude-sonnet-5-5"). Used only when the exact id is not configured."""
    m = GEO_PREFIX.sub("", model_id)
    return m[len("anthropic."):] if m.startswith("anthropic.") else m


def _int(v, what, minimum=1, allow_none=False):
    if v is None and allow_none:
        return None
    if isinstance(v, bool) or not isinstance(v, int) or v < minimum:
        raise ConfigError("%s must be an integer >= %d" % (what, minimum))
    return v


def _known(obj, keys, what):
    if not isinstance(obj, dict):
        raise ConfigError("%s must be an object" % what)
    extra = sorted(k for k in obj if k not in keys and not k.startswith("_"))
    if extra:
        raise ConfigError("%s: unknown key(s) %s" % (what, ", ".join(extra)))


def parse_config(raw):
    """Validate a config dict; return the normalised config. Raises ConfigError naming the first problem."""
    _known(raw, ("region", "endpoint", "allow_plain_http", "identity", "models", "agents", "limits", "guardrail",
                 "audit_body_sha256"), "config")
    region = raw.get("region")
    if not isinstance(region, str) or not REGION_RE.fullmatch(region):
        raise ConfigError("region must be an AWS region name such as us-east-1")
    endpoint = raw.get("endpoint") or "https://bedrock-runtime.%s.amazonaws.com" % region
    u = urllib.parse.urlsplit(endpoint)
    if u.scheme not in ("https", "http") or not u.hostname or u.query or u.fragment or u.username:
        raise ConfigError("endpoint must be https://host[:port][/base-path]")
    if u.scheme == "http" and not (_is_loopback(u.hostname) or raw.get("allow_plain_http") is True):
        raise ConfigError("endpoint is plain http: allowed only for a loopback host or with allow_plain_http: true")
    identity = raw.get("identity", "token")
    if identity not in ("token", "source_ip", "token+source_ip"):
        raise ConfigError("identity must be token, source_ip or token+source_ip")
    models = raw.get("models")
    if not isinstance(models, dict) or not models:
        raise ConfigError("models must map at least one model name to a Bedrock model id, profile id or ARN")
    for k, v in models.items():
        if not isinstance(k, str) or not PATH_MODEL_RE.fullmatch(k):
            raise ConfigError("models: bad model name %r" % (k,))
        if not isinstance(v, str) or not MAPPED_RE.fullmatch(v) or ("/" in v and not ARN_RE.fullmatch(v)):
            raise ConfigError("models.%s: %r is not a Bedrock model id, inference profile id or bedrock ARN" % (k, v))
    limits = dict(LIMIT_DEFAULTS)
    lr = raw.get("limits", {})
    _known(lr, tuple(LIMIT_DEFAULTS), "limits")
    limits.update(lr)
    _int(limits["max_body_bytes"], "limits.max_body_bytes", 1024)
    _int(limits["max_tokens"], "limits.max_tokens")
    _int(limits["timeout"], "limits.timeout")
    _int(limits["unparsed_request_tokens"], "limits.unparsed_request_tokens", 0, allow_none=True)
    if limits["refusal_status"] not in (400, 403):
        raise ConfigError("limits.refusal_status must be 400 or 403")
    if limits["max_tokens_mode"] not in ("clamp", "refuse"):
        raise ConfigError("limits.max_tokens_mode must be clamp or refuse")
    agents = raw.get("agents")
    if not isinstance(agents, dict) or not agents:
        raise ConfigError("agents must name at least one agent")
    out_agents = {}
    for name, a in agents.items():
        if not AGENT_RE.fullmatch(name):
            raise ConfigError("agents: bad agent name %r" % name)
        _known(a, ("models", "daily_tokens", "daily_requests", "max_tokens", "sources"), "agents.%s" % name)
        ms = a.get("models")
        if not isinstance(ms, list) or not ms or not all(isinstance(m, str) for m in ms):
            raise ConfigError("agents.%s.models must be a non-empty list of model names (or [\"*\"])" % name)
        for m in ms:
            if m != "*" and m not in models:
                raise ConfigError("agents.%s.models names %r, which is not in models" % (name, m))
        sources = a.get("sources", [])
        if not isinstance(sources, list):
            raise ConfigError("agents.%s.sources must be a list of IP addresses" % name)
        for s in sources:
            try:
                ipaddress.ip_address(s)
            except (ValueError, TypeError):
                raise ConfigError("agents.%s.sources: %r is not an IP address" % (name, s))
        if identity != "token" and not sources:
            raise ConfigError("agents.%s.sources is empty, but identity is %s" % (name, identity))
        out_agents[name] = {
            "models": list(ms), "sources": list(sources),
            "daily_tokens": _int(a.get("daily_tokens"), "agents.%s.daily_tokens" % name, allow_none=True),
            "daily_requests": _int(a.get("daily_requests"), "agents.%s.daily_requests" % name, allow_none=True),
            "max_tokens": min(_int(a.get("max_tokens", limits["max_tokens"]), "agents.%s.max_tokens" % name),
                              limits["max_tokens"]),
        }
    guard = raw.get("guardrail")
    if guard is not None:
        _known(guard, ("identifier", "version", "trace"), "guardrail")
        if not isinstance(guard.get("identifier"), str) or not isinstance(guard.get("version"), str):
            raise ConfigError("guardrail needs identifier and version (strings)")
        if guard.get("trace", "DISABLED") not in ("ENABLED", "DISABLED", "ENABLED_FULL"):
            raise ConfigError("guardrail.trace must be ENABLED, DISABLED or ENABLED_FULL")
    if not isinstance(raw.get("audit_body_sha256", False), bool):
        raise ConfigError("audit_body_sha256 must be true or false")
    return {"region": region, "endpoint": endpoint.rstrip("/"), "identity": identity, "models": dict(models),
            "agents": out_agents, "limits": limits, "guardrail": guard,
            "audit_body_sha256": raw.get("audit_body_sha256", False)}


def load_config(path):
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except ValueError as exc:
        raise ConfigError("%s is not valid JSON: %s" % (path, exc))
    return parse_config(raw)


def load_tokens(path):
    """'<sha256 hex of the token>  <agent>' per line, '#' comments. Returns {hash: agent}."""
    out = {}
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]) or not AGENT_RE.fullmatch(parts[1]):
                raise ConfigError("%s line %d: expected '<sha256 hex>  <agent>'" % (path, n))
            out[parts[0]] = parts[1]
    return out


def load_audit_module():
    here = os.path.dirname(os.path.realpath(__file__))
    for d in (ENV("DETERMINITY_LIB"), os.path.join(here, "..", "..", "lib"), "/usr/local/lib/determinity"):
        p = os.path.join(d, "audit.py") if d else ""
        if p and os.path.isfile(p):
            spec = importlib.util.spec_from_file_location("determinity_audit", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise RuntimeError("audit is on but lib/audit.py was not found (set DETERMINITY_LIB)")


# ---------------------------------------------------------------- credentials

class Credentials:
    """Where the gateway's AWS credential comes from. Files are re-read when they change, so rotated session
    credentials apply without a restart. Nothing here is ever logged."""

    def __init__(self, mode="auto", creds_dir="", profile="default", strict=True, environ=None):
        if mode not in ("auto", "bearer", "env", "file"):
            raise ConfigError("MODEL_GATEWAY_AWS_AUTH must be auto, bearer, env or file")
        self.mode, self.creds_dir, self.profile, self.strict = mode, creds_dir, profile or "default", strict
        self.env = os.environ if environ is None else environ
        self._cache = {}

    def _read(self, path):
        st = os.stat(path)
        if self.strict and st.st_mode & 0o077:
            raise Refuse(503, "credential file %s is mode %o; it must be 0600 or stricter"
                         % (os.path.basename(path), stat.S_IMODE(st.st_mode)), "error")
        key = (path, st.st_mtime_ns, st.st_size)
        if key not in self._cache:
            with open(path, encoding="utf-8") as fh:
                self._cache = {key: fh.read()}
        return self._cache[key]

    def bearer_file(self):
        return os.path.join(self.creds_dir, "bedrock-api-key") if self.creds_dir else ""

    def creds_file(self):
        return self.env.get("AWS_SHARED_CREDENTIALS_FILE") or (
            os.path.join(self.creds_dir, "aws-credentials") if self.creds_dir else "")

    def _bearer(self):
        tok = (self.env.get("AWS_BEARER_TOKEN_BEDROCK") or "").strip()
        if not tok and self.bearer_file() and os.path.exists(self.bearer_file()):
            tok = self._read(self.bearer_file()).strip()
        return ("bearer", tok) if tok else None

    def _env_keys(self):
        ak, sk = self.env.get("AWS_ACCESS_KEY_ID"), self.env.get("AWS_SECRET_ACCESS_KEY")
        if ak and sk:
            return ("sigv4", mg_sigv4.Credentials(ak, sk, self.env.get("AWS_SESSION_TOKEN"), "env"))
        return None

    def _file(self):
        path = self.creds_file()
        if not path or not os.path.exists(path):
            return None
        cp = configparser.RawConfigParser()
        cp.read_string(self._read(path))
        if not cp.has_section(self.profile):
            raise Refuse(503, "profile %s is not in the credentials file" % self.profile, "error")
        sec = cp[self.profile]
        ak, sk = sec.get("aws_access_key_id"), sec.get("aws_secret_access_key")
        if not ak or not sk:
            raise Refuse(503, "profile %s has no access key pair" % self.profile, "error")
        return ("sigv4", mg_sigv4.Credentials(ak.strip(), sk.strip(), (sec.get("aws_session_token") or "").strip(),
                                              "file:" + self.profile))

    def get(self):
        order = {"auto": (self._bearer, self._env_keys, self._file), "bearer": (self._bearer,),
                 "env": (self._env_keys,), "file": (self._file,)}[self.mode]
        for f in order:
            got = f()
            if got:
                return got
        raise Refuse(503, "the gateway has no AWS credential (MODEL_GATEWAY_AWS_AUTH=%s)" % self.mode, "error")

    def describe(self):
        try:
            kind, c = self.get()
        except Refuse as r:
            return None, r.reason
        return kind, "Bedrock API key" if kind == "bearer" else "SigV4, %r" % c


# ---------------------------------------------------------------- budget

class Budget:
    """Per-agent daily (UTC) usage, persisted in a JSON state file so a restart does not reset it."""

    def __init__(self, path):
        self.path, self.lock = path, threading.Lock()
        self.state = {"day": self.today(), "agents": {}}
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    st = json.load(fh)
                if isinstance(st, dict) and isinstance(st.get("agents"), dict):
                    self.state = st
            except (OSError, ValueError):
                pass  # an unreadable state file starts a fresh day; --check reports it

    @staticmethod
    def today():
        return time.strftime("%Y-%m-%d", time.gmtime())

    def _row(self, agent):
        if self.state.get("day") != self.today():
            self.state = {"day": self.today(), "agents": {}}
        return self.state["agents"].setdefault(agent, {"tokens": 0, "requests": 0, "input_tokens": 0,
                                                       "output_tokens": 0, "unparsed": 0})

    def check(self, agent, profile):
        with self.lock:
            row = self._row(agent)
            if profile["daily_tokens"] is not None and row["tokens"] >= profile["daily_tokens"]:
                return "daily token budget exhausted (%d of %d used today, UTC)" % (row["tokens"], profile["daily_tokens"])
            if profile["daily_requests"] is not None and row["requests"] >= profile["daily_requests"]:
                return "daily request budget exhausted (%d of %d used today, UTC)" % (row["requests"], profile["daily_requests"])
            return None

    def add(self, agent, tokens, input_tokens=0, output_tokens=0, unparsed=False):
        with self.lock:
            row = self._row(agent)
            row["requests"] += 1
            row["tokens"] += int(tokens)
            row["input_tokens"] += int(input_tokens or 0)
            row["output_tokens"] += int(output_tokens or 0)
            row["unparsed"] += 1 if unparsed else 0
            self._save()
            return dict(row)

    def usage(self, agent):
        with self.lock:
            return dict(self._row(agent))

    def _save(self):
        if not self.path:
            return
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.state, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)


# ---------------------------------------------------------------- usage parsing

def usage_from_message(msg):
    """(input_tokens, output_tokens) from an Anthropic message or message_start usage block."""
    u = (msg or {}).get("usage") or {}
    if not isinstance(u, dict) or "input_tokens" not in u:
        return None, None
    inp = sum(int(u.get(k) or 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
    return inp, int(u.get("output_tokens") or 0)


class StreamUsage:
    """Reads token usage from a copy of the Bedrock event stream. Never changes what the agent receives."""

    def __init__(self):
        self.decoder = mg_eventstream.Decoder()
        self.failed = False
        self.input = self.output = None
        self.metrics = None
        self.exception = None

    def feed(self, data):
        if self.failed:
            return
        try:
            for headers, payload in self.decoder.feed(data):
                if headers.get(":message-type") == "exception":
                    self.exception = str(headers.get(":exception-type"))[:64]
                    continue
                ev = mg_eventstream.chunk_event(headers, payload)
                if not isinstance(ev, dict):
                    continue
                t = ev.get("type")
                if t == "message_start":
                    i, o = usage_from_message(ev.get("message"))
                    if i is not None:
                        self.input, self.output = i, o
                elif t == "message_delta" and isinstance(ev.get("usage"), dict):
                    if "output_tokens" in ev["usage"]:
                        self.output = int(ev["usage"]["output_tokens"] or 0)
                    if ev["usage"].get("input_tokens") is not None and self.input is None:
                        self.input = int(ev["usage"]["input_tokens"])
                m = ev.get("amazon-bedrock-invocationMetrics")
                if isinstance(m, dict) and "inputTokenCount" in m:
                    self.metrics = (int(m.get("inputTokenCount") or 0), int(m.get("outputTokenCount") or 0))
        except (mg_eventstream.EventStreamError, ValueError, TypeError, KeyError, struct.error):
            self.failed = True

    def result(self):
        if self.metrics:
            return self.metrics[0], self.metrics[1], "stream-metrics"
        if self.input is not None and self.output is not None:
            return self.input, self.output, "stream-usage"
        return None, None, "unknown"


# ---------------------------------------------------------------- mock upstream

class MockResponse:
    """A Bedrock-shaped answer produced in-process (--mock-upstream). read1() yields one message per call."""

    def __init__(self, status, headers, chunks, delay=0.0):
        self.status, self.headers, self.chunks, self.delay = status, headers, list(chunks), delay

    def getheaders(self):
        return list(self.headers)

    def read1(self, n=-1):
        if not self.chunks:
            return b""
        if self.delay:
            time.sleep(self.delay)
        return self.chunks.pop(0)

    def read(self, n=-1):
        out = b"".join(self.chunks)
        self.chunks = []
        return out

    def close(self):
        self.chunks = []


MOCK_TEXT = "ok"


def mock_events(model, input_tokens, text=MOCK_TEXT):
    return [
        {"type": "message_start", "message": {"id": "msg_mock", "type": "message", "role": "assistant", "model": model,
                                              "content": [], "stop_reason": None, "stop_sequence": None,
                                              "usage": {"input_tokens": input_tokens, "output_tokens": 1}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None},
         "usage": {"output_tokens": 2}},
        {"type": "message_stop", "amazon-bedrock-invocationMetrics": {
            "inputTokenCount": input_tokens, "outputTokenCount": 2, "invocationLatency": 5, "firstByteLatency": 2}},
    ]


def mock_bedrock(model, stream, body, delay=0.01):
    input_tokens = max(1, len(body) // 4)
    rid = [("x-amzn-RequestId", "mock-%d" % int(time.time() * 1000))]
    if stream:
        chunks = [mg_eventstream.bedrock_chunk(e) for e in mock_events(model, input_tokens)]
        return MockResponse(200, [("Content-Type", STREAM_TYPE), ("x-amzn-bedrock-content-type", "application/json")]
                            + rid, chunks, delay)
    msg = {"id": "msg_mock", "type": "message", "role": "assistant", "model": model,
           "content": [{"type": "text", "text": MOCK_TEXT}], "stop_reason": "end_turn", "stop_sequence": None,
           "usage": {"input_tokens": input_tokens, "output_tokens": 2}}
    data = json.dumps(msg).encode()
    return MockResponse(200, [("Content-Type", "application/json"), ("X-Amzn-Bedrock-Input-Token-Count", str(input_tokens)),
                              ("X-Amzn-Bedrock-Output-Token-Count", "2")] + rid, [data])


# ---------------------------------------------------------------- the gateway

class ModelGateway:
    def __init__(self, cfg):
        """cfg: the runtime settings from settings() (paths, flags) plus "config" (parse_config output) and
        "tokens" ({hash: agent})."""
        self.cfg = cfg
        self.conf = cfg["config"]
        self.tokens = cfg["tokens"]
        self.mock = cfg.get("mock", False)
        self.creds = cfg.get("credentials") or Credentials(
            cfg.get("aws_auth", "auto"), cfg.get("creds", ""), cfg.get("profile", "default"), cfg.get("strict_creds", True))
        self.budget = Budget(cfg.get("state", ""))
        self.audit = None
        self.audit_broken = False
        self.body_sha = self.conf["audit_body_sha256"] or cfg.get("audit_body_sha256", False)
        if cfg.get("audit"):
            self.audit = load_audit_module().AuditWriter(cfg["audit"], "model-gateway")
        u = urllib.parse.urlsplit(self.conf["endpoint"])
        self.up_scheme, self.up_host, self.up_port = u.scheme, u.hostname, u.port
        self.up_base = u.path.rstrip("/")
        self.up_hostheader = u.netloc
        self.log_lock = threading.Lock()
        self.policy_status = self.conf["limits"]["refusal_status"]
        self.upstream_factory = None  # tests may replace the connection factory

    # -- decisions
    def disabled(self):
        p = self.cfg.get("disable")
        return bool(p) and os.path.exists(p)

    def identify(self, headers, source_ip):
        mode = self.conf["identity"]
        token = (headers.get(TOKEN_HEADER) or "").strip()
        if not token:
            auth = headers.get("Authorization") or ""
            if auth[:7].lower() == "bearer ":
                token = auth[7:].strip()
        by_token = None
        if mode in ("token", "token+source_ip"):
            if not token:
                raise Refuse(401, "no gateway token (send %s or Authorization: Bearer)" % TOKEN_HEADER)
            h = hashlib.sha256(token.encode("utf-8")).hexdigest()
            for known, agent in self.tokens.items():
                if hmac.compare_digest(known, h):
                    by_token = agent
            if by_token is None:
                raise Refuse(401, "unknown gateway token")
        by_ip = None
        if mode in ("source_ip", "token+source_ip"):
            for agent, prof in self.conf["agents"].items():
                if source_ip in prof["sources"]:
                    by_ip = agent
                    break
            if by_ip is None:
                raise Refuse(401, "source address %s is not registered to an agent" % source_ip)
        if mode == "token+source_ip" and by_token != by_ip:
            raise Refuse(401, "token and source address belong to different agents")
        agent = by_token or by_ip
        if agent not in self.conf["agents"]:
            raise Refuse(self.policy_status, "agent %s has no model-gateway profile" % agent)
        return agent

    def resolve_model(self, agent, path_model):
        models = self.conf["models"]
        name = path_model if path_model in models else normalize_model(path_model)
        if name not in models:
            raise Refuse(self.policy_status, "model %s is not configured on this gateway" % path_model)
        allowed = self.conf["agents"][agent]["models"]
        if "*" not in allowed and name not in allowed:
            raise Refuse(self.policy_status, "agent %s may not use model %s" % (agent, name))
        return name, models[name]

    def check_body(self, agent, body):
        try:
            j = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise Refuse(400, "request body is not JSON")
        if not isinstance(j, dict):
            raise Refuse(400, "request body must be a JSON object")
        mt = j.get("max_tokens")
        if isinstance(mt, bool) or not isinstance(mt, int) or mt < 1:
            raise Refuse(400, "max_tokens must be a positive integer")
        ceiling = self.conf["agents"][agent]["max_tokens"]
        info = {"max_tokens": mt}
        if mt > ceiling:
            if self.conf["limits"]["max_tokens_mode"] == "refuse":
                raise Refuse(400, "max_tokens %d is over the ceiling %d" % (mt, ceiling))
            j["max_tokens"] = ceiling
            th = j.get("thinking")
            if isinstance(th, dict) and isinstance(th.get("budget_tokens"), int) and th["budget_tokens"] >= ceiling:
                th["budget_tokens"] = max(1, ceiling - 1)
            info = {"max_tokens": ceiling, "max_tokens_requested": mt}
            body = json.dumps(j, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return body, info

    # -- upstream
    def upstream_request(self, mapped, stream, body, accept):
        suffix = "invoke-with-response-stream" if stream else "invoke"
        path = "%s/model/%s/%s" % (self.up_base, urllib.parse.quote(mapped, safe=""), suffix)
        headers = [("Host", self.up_hostheader), ("Content-Type", "application/json"), ("Accept", accept)]
        g = self.conf.get("guardrail")
        if g:
            headers += [("X-Amzn-Bedrock-GuardrailIdentifier", g["identifier"]),
                        ("X-Amzn-Bedrock-GuardrailVersion", g["version"]),
                        ("X-Amzn-Bedrock-Trace", g.get("trace", "DISABLED"))]
        if not self.mock:
            kind, cred = self.creds.get()
            if kind == "bearer":
                headers.append(("Authorization", "Bearer " + cred))
            else:
                headers, _ = mg_sigv4.sign("POST", path, "", headers, body, cred, self.conf["region"], "bedrock")
        headers += [("Content-Length", str(len(body))), ("User-Agent", "determinity-model-gateway/" + VERSION),
                    ("Accept-Encoding", "identity")]
        return path, headers

    def open_upstream(self, path, headers, body, mapped, stream):
        if self.mock:
            return mock_bedrock(mapped, stream, body)
        if self.upstream_factory:
            conn = self.upstream_factory()
        elif self.up_scheme == "https":
            conn = http.client.HTTPSConnection(self.up_host, self.up_port or 443, timeout=self.conf["limits"]["timeout"],
                                               context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(self.up_host, self.up_port or 80, timeout=self.conf["limits"]["timeout"])
        conn.putrequest("POST", path, skip_host=True, skip_accept_encoding=True)
        for k, v in headers:
            conn.putheader(k, v)
        conn.endheaders(body)
        resp = conn.getresponse()
        resp._determinity_conn = conn
        return resp

    # -- audit and log
    def record(self, info):
        line = "%s agent=%s model=%s -> %s decision=%s status=%s ms=%s in=%s out=%s%s" % (
            time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), info.get("agent") or "-", info.get("path_model") or "-",
            info.get("model") or "-", info["decision"], info.get("status"), info.get("latency_ms"),
            info.get("input_tokens"), info.get("output_tokens"),
            (" reason=" + info["reason"]) if info.get("reason") else "")
        if self.cfg.get("log", True):
            with self.log_lock:
                print(line, flush=True)
        if not self.audit:
            return True
        detail = {k: info.get(k) for k in (
            "path_model", "model", "model_name", "status", "latency_ms", "request_bytes", "response_bytes",
            "input_tokens", "output_tokens", "usage_source", "charged_tokens", "max_tokens", "max_tokens_requested",
            "reason", "source_ip", "session_id", "client_aborted", "upstream_error") if info.get(k) is not None}
        try:
            self.audit.write(actor=("agent:%s" % info["agent"]) if info.get("agent") else (
                                 "unauthenticated" if info.get("status") == 401 else "client:%s" % info.get("source_ip")),
                             action=info["action"], decision=info["decision"], agent=info.get("agent"),
                             params_hash=info.get("body_sha256"), upstream_status=info.get("upstream_status"),
                             detail=detail)
            self.audit_broken = False
            return True
        except Exception as exc:
            self.audit_broken = True
            print("audit write failed (%s): further requests are refused until it works" % type(exc).__name__,
                  file=sys.stderr, flush=True)
            return False

    # -- one request
    def serve(self, h):
        t0 = time.monotonic()
        method = h.command
        raw_path = h.path
        path, _, query = raw_path.partition("?")
        info = {"source_ip": h.client_address[0], "decision": "refuse", "action": ("%s %s" % (method, path))[:300],
                "request_bytes": 0, "response_bytes": 0}
        sid = h.headers.get("X-Claude-Code-Session-Id") or ""
        if SESSION_RE.fullmatch(sid):
            info["session_id"] = sid
        body_read = False
        try:
            m = ROUTE.fullmatch(path) if method == "POST" and not query else None
            if m:
                path_model = urllib.parse.unquote(m.group(1))
                stream = m.group(2) == "invoke-with-response-stream"
                info["action"] = ("invoke-stream " if stream else "invoke ") + path_model[:200]
            if self.disabled():
                raise Refuse(self.policy_status, "model gateway disabled by the operator (kill switch)")
            if method not in ("POST", "GET"):
                raise Refuse(405, "method not allowed")
            if not m:
                raise Refuse(404, "path not allowed: only POST /model/<id>/invoke and /invoke-with-response-stream")
            if not PATH_MODEL_RE.fullmatch(path_model):
                raise Refuse(400, "bad model id in path")
            info["path_model"] = path_model
            agent = self.identify(h.headers, h.client_address[0])
            info["agent"] = agent
            if h.headers.get("Transfer-Encoding"):
                raise Refuse(411, "send the body with Content-Length")
            try:
                length = int(h.headers.get("Content-Length") or "")
            except ValueError:
                raise Refuse(411, "Content-Length is required")
            if length < 0 or length > self.conf["limits"]["max_body_bytes"]:
                raise Refuse(413, "request body %d bytes is over the %d byte limit" % (length, self.conf["limits"]["max_body_bytes"]))
            body = h.rfile.read(length)
            body_read = True
            info["request_bytes"] = len(body)
            if self.body_sha:
                info["body_sha256"] = hashlib.sha256(body).hexdigest()
            if self.audit and self.audit_broken:
                raise Refuse(503, "audit log cannot be written; refusing until it can", "error")
            name, mapped = self.resolve_model(agent, path_model)
            info.update(model=mapped, model_name=name)
            body, binfo = self.check_body(agent, body)
            info.update(binfo)
            reason = self.budget.check(agent, self.conf["agents"][agent])
            if reason:
                raise Refuse(self.policy_status, reason)
            accept = h.headers.get("Accept") or ""
            accept = accept if accept in ACCEPTS else ("application/json")
            upath, uheaders = self.upstream_request(mapped, stream, body, accept)
        except Refuse as r:
            info.update(status=r.status, reason=r.reason, decision=r.decision)
            if not body_read and method == "POST":
                h.close_connection = True
            info["latency_ms"] = int((time.monotonic() - t0) * 1000)
            self.record(info)  # before the answer: the audit event exists once the agent has its reply
            self.reply_refusal(h, r)
            return
        self.forward(h, info, t0, agent, mapped, stream, upath, uheaders, body)

    def reply_refusal(self, h, r):
        data = json.dumps({"message": "determinity model gateway: " + r.reason, "error": "refused" if r.decision == "refuse"
                           else "unavailable", "reason": r.reason}).encode()
        try:
            h.send_response(r.status)
            h.send_header("Content-Type", "application/json")
            h.send_header("x-amzn-ErrorType", ERROR_TYPES.get(r.status, "AccessDeniedException"))
            h.send_header("x-should-retry", "false")  # Anthropic SDKs honour it: a policy refusal will not change
            h.send_header("Content-Length", str(len(data)))
            if h.close_connection:
                h.send_header("Connection", "close")
            h.end_headers()
            h.wfile.write(data)
        except OSError:
            pass

    def forward(self, h, info, t0, agent, mapped, stream, upath, uheaders, body):
        info["decision"] = "allow"
        try:
            resp = self.open_upstream(upath, uheaders, body, mapped, stream)
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            info.update(decision="error", upstream_error=type(exc).__name__)
            info.update(status=502, reason="upstream unreachable", latency_ms=int((time.monotonic() - t0) * 1000))
            self.budget.add(agent, 0)
            self.record(info)
            self.reply_refusal(h, Refuse(502, "Bedrock endpoint unreachable (%s)" % type(exc).__name__, "error"))
            return
        status = resp.status
        info["upstream_status"] = info["status"] = status
        rh = [(k, v) for k, v in resp.getheaders() if k.lower() in RESPONSE_HEADERS]
        ctype = dict((k.lower(), v) for k, v in rh).get("content-type", "")
        state = {"sent": 0, "aborted": False}

        def account(inp, out, source):
            """Charge the budget and write the audit event. Runs before the agent gets the last byte."""
            if status == 200 and inp is not None:
                charged = inp + out
                self.budget.add(agent, charged, inp, out)
            elif status == 200:
                fallback = self.conf["limits"]["unparsed_request_tokens"]
                charged = info.get("max_tokens", 0) if fallback is None else fallback
                self.budget.add(agent, charged, unparsed=True)
            else:
                charged = 0
                self.budget.add(agent, 0)
            if state["aborted"]:
                info["client_aborted"] = True
            info.update(input_tokens=inp, output_tokens=out, usage_source=source if status == 200 else None,
                        charged_tokens=charged, response_bytes=state["sent"],
                        latency_ms=int((time.monotonic() - t0) * 1000))
            self.record(info)

        try:
            if stream and status == 200 and ctype.startswith(STREAM_TYPE):
                usage = StreamUsage()
                h.send_response(status)
                for k, v in rh:
                    h.send_header(k, v)
                h.send_header("Transfer-Encoding", "chunked")
                h.end_headers()
                h.wfile.flush()
                read = getattr(resp, "read1", None) or resp.read
                while True:
                    try:
                        chunk = read(65536)
                    except (OSError, http.client.HTTPException) as exc:
                        info["upstream_error"] = type(exc).__name__
                        break
                    if not chunk:
                        break
                    usage.feed(chunk)
                    try:
                        h.wfile.write(b"%x\r\n" % len(chunk) + chunk + b"\r\n")
                        h.wfile.flush()
                    except OSError:
                        state["aborted"] = True
                        break
                    state["sent"] += len(chunk)
                if usage.exception:
                    info["upstream_error"] = usage.exception
                account(*usage.result())
                if not state["aborted"]:
                    try:
                        h.wfile.write(b"0\r\n\r\n")
                        h.wfile.flush()
                    except OSError:
                        pass
            else:
                data = resp.read(MAX_RESPONSE + 1)
                if len(data) > MAX_RESPONSE:
                    data = data[:MAX_RESPONSE]
                    info["upstream_error"] = "response over %d bytes cut" % MAX_RESPONSE
                inp = out = None
                source = "unknown"
                if status == 200:
                    try:
                        inp, out = usage_from_message(json.loads(data.decode("utf-8")))
                        source = "body" if inp is not None else "unknown"
                    except (ValueError, UnicodeDecodeError, AttributeError):
                        pass
                    if inp is None:
                        hd = dict((k.lower(), v) for k, v in rh)
                        try:
                            inp = int(hd["x-amzn-bedrock-input-token-count"])
                            out = int(hd["x-amzn-bedrock-output-token-count"])
                            source = "headers"
                        except (KeyError, ValueError):
                            inp = out = None
                state["sent"] = len(data)
                account(inp, out, source)
                try:
                    h.send_response(status)
                    for k, v in rh:
                        h.send_header(k, v)
                    h.send_header("Content-Length", str(len(data)))
                    h.end_headers()
                    h.wfile.write(data)
                except OSError:
                    state["aborted"] = True
        finally:
            try:
                resp.close()
                conn = getattr(resp, "_determinity_conn", None)
                if conn is not None:
                    conn.close()
            except Exception:
                pass
        if state["aborted"]:
            h.close_connection = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "determinity-model-gateway"
    sys_version = ""

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/healthz":
            data = json.dumps({"ok": True, "mock": self.server.gw.mock}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.server.gw.serve(self)

    def do_POST(self):
        self.server.gw.serve(self)

    do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = do_POST


# ---------------------------------------------------------------- CLI

def _flag(name, default):
    return (ENV(name, default) or "").strip().lower() in ("1", "true", "yes", "on")


def settings(mock=False):
    audit = ENV("MODEL_GATEWAY_AUDIT", "/var/lib/determinity/model-gateway/audit.jsonl")
    return {
        "bind": ENV("MODEL_GATEWAY_BIND", "127.0.0.1"), "port": int(ENV("MODEL_GATEWAY_PORT", "8791")),
        "config_path": ENV("MODEL_GATEWAY_CONFIG", "/etc/determinity/model-gateway/config.json"),
        "tokens_path": ENV("MODEL_GATEWAY_TOKENS", "/etc/determinity/model-gateway/tokens"),
        "creds": ENV("MODEL_GATEWAY_CREDS") or ENV("CREDENTIALS_DIRECTORY") or "/etc/determinity/model-gateway/creds",
        "strict_creds": _flag("MODEL_GATEWAY_STRICT_CREDS", "1"),
        "aws_auth": ENV("MODEL_GATEWAY_AWS_AUTH", "auto"), "profile": ENV("AWS_PROFILE", "default"),
        "state": ENV("MODEL_GATEWAY_STATE", "/var/lib/determinity/model-gateway/usage.json"),
        "disable": ENV("MODEL_GATEWAY_DISABLE", "/etc/determinity/model-gateway.disable"),
        "audit": "" if audit.strip().lower() in ("", "off", "none") else audit,
        "audit_body_sha256": _flag("MODEL_GATEWAY_AUDIT_BODY_SHA256", "0"),
        "mock": mock,
    }


def build(s):
    s = dict(s)
    s["config"] = load_config(s["config_path"])
    tokens_needed = s["config"]["identity"] != "source_ip"
    s["tokens"] = load_tokens(s["tokens_path"]) if (tokens_needed or os.path.exists(s["tokens_path"])) else {}
    return s


def check(s, out=print):
    errors, warnings = [], []
    try:
        s = build(s)
    except (OSError, ConfigError) as exc:
        out("error: %s" % exc)
        return 1
    conf = s["config"]
    for agent in sorted(set(s["tokens"].values()) - set(conf["agents"])):
        warnings.append("token for %s, which has no profile in config agents (it will be refused)" % agent)
    if conf["identity"] != "source_ip":
        for agent in sorted(set(conf["agents"]) - set(s["tokens"].values())):
            warnings.append("agent %s has no token in %s" % (agent, s["tokens_path"]))
    for agent, p in sorted(conf["agents"].items()):
        if p["daily_tokens"] is None and p["daily_requests"] is None:
            warnings.append("agent %s has no daily budget" % agent)
    if not s["mock"]:
        try:
            kind, desc = Credentials(s["aws_auth"], s["creds"], s["profile"], s["strict_creds"]).describe()
        except ConfigError as exc:
            kind, desc = None, str(exc)
        if kind is None:
            errors.append(desc)
        else:
            out("credential: %s" % desc)
    if not s["audit"]:
        warnings.append("MODEL_GATEWAY_AUDIT is off: model requests are not written to the hash-chained audit log")
    if conf["endpoint"].startswith("http://"):
        warnings.append("endpoint %s is plain http" % conf["endpoint"])
    if s["state"] and os.path.exists(s["state"]):
        try:
            with open(s["state"], encoding="utf-8") as fh:
                json.load(fh)
        except (OSError, ValueError):
            warnings.append("usage state %s is unreadable: budgets restart from zero" % s["state"])
    for w in warnings:
        out("warning: " + w)
    for e in errors:
        out("error: " + e)
    out("region: %s, endpoint: %s, models: %d, agents: %d, tokens: %d, identity: %s, errors: %d" % (
        conf["region"], conf["endpoint"], len(conf["models"]), len(conf["agents"]), len(s["tokens"]),
        conf["identity"], len(errors)))
    return 1 if errors else 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="model-gateway", description="Bedrock model gateway for agent containers.")
    ap.add_argument("--check", action="store_true", help="validate config, tokens and credentials; exit 0 clean, 1 on errors")
    ap.add_argument("--mock-upstream", action="store_true", help="answer like Bedrock without contacting AWS")
    ap.add_argument("--hash-token", action="store_true", help="read a token on stdin, print its tokens-file hash")
    ap.add_argument("--agent", default="<agent>", help="agent name for --hash-token")
    a = ap.parse_args(argv)
    if a.hash_token:
        tok = sys.stdin.readline().strip()
        if not tok:
            print("model-gateway: empty token", file=sys.stderr)
            return 2
        print("%s  %s" % (hashlib.sha256(tok.encode()).hexdigest(), a.agent))
        return 0
    s = settings(a.mock_upstream)
    if a.check:
        return check(s)
    try:
        s = build(s)
        gw = ModelGateway(s)
    except (OSError, ConfigError, RuntimeError) as exc:
        print("model-gateway: %s" % exc, file=sys.stderr)
        return 1
    srv = ThreadingHTTPServer((s["bind"], s["port"]), Handler)
    srv.daemon_threads = True
    srv.gw = gw
    print("model-gateway listening on %s:%d (%s, region %s, identity %s, audit %s)" % (
        s["bind"], s["port"], "MOCK upstream" if gw.mock else gw.conf["endpoint"], gw.conf["region"],
        gw.conf["identity"], "on" if gw.audit else "off"), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
