#!/usr/bin/env python3
"""model-gateway: SigV4 against AWS's published vectors, event stream framing, config, path allow/refuse, model
mapping, header stripping, streaming passthrough with chunked delivery, budgets, kill switch, identity and the
hash-chained audit log. A local fake Bedrock endpoint stands in for AWS.
Run: python3 test_model_gateway.py"""
import base64
import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import mg_eventstream as es
import mg_sigv4 as sv
import model_gateway as mg

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
VERIFY = os.path.join(REPO, "bin", "determinity-audit-verify")
TOKEN_A, TOKEN_B = "token-for-agent-a", "token-for-agent-b"
AK, SK = "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
PROMPT_MARKER = "SECRET-PROMPT-CONTENT-7f3a"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def parse_req(req):
    head, _, body = req.partition("\n\n")
    lines = head.split("\n")
    method, rest = lines[0].split(" ", 1)
    path, _, query = rest.rsplit(" ", 1)[0].partition("?")
    hdrs = []
    for line in lines[1:]:
        if line[:1] in (" ", "\t") and hdrs:
            hdrs[-1] = (hdrs[-1][0], hdrs[-1][1] + " " + line.strip())
            continue
        k, _, v = line.partition(":")
        hdrs.append((k, v))
    return method, path, query, hdrs, body.encode()


class SigV4Vectors(unittest.TestCase):
    """Every case of the AWS SigV4 test suite we copy: canonical request, string to sign and Authorization."""

    def test_aws_published_vectors(self):
        with open(os.path.join(HERE, "testdata", "sigv4_vectors.json")) as fh:
            fx = json.load(fh)
        self.assertGreaterEqual(len(fx["cases"]), 25)
        for name, case in sorted(fx["cases"].items()):
            with self.subTest(name):
                m, p, q, h, b = parse_req(case["req"])
                tok = [v for k, v in h if k.lower() == "x-amz-security-token"] or [fx.get("session_tokens", {}).get(name)]
                h = [x for x in h if x[0].lower() not in ("x-amz-date", "x-amz-security-token")]
                creds = sv.Credentials(fx["access_key"], fx["secret_key"], tok[0])
                out, d = sv.sign(m, p, q, h, b, creds, fx["region"], fx["service"], amz_date=fx["amz_date"],
                                 sign_token=name != "post-sts-header-after")
                self.assertEqual(d["creq"], case["creq"])
                self.assertEqual(d["sts"], case["sts"])
                self.assertEqual(dict((k.lower(), v) for k, v in out)["authorization"], case["authz"])

    def test_bedrock_model_id_is_encoded_twice_in_the_canonical_uri(self):
        path = "/model/%s/invoke" % urllib_quote("us.anthropic.claude-x-v1:0")
        self.assertEqual(path, "/model/us.anthropic.claude-x-v1%3A0/invoke")
        self.assertEqual(sv.canonical_uri(path), "/model/us.anthropic.claude-x-v1%253A0/invoke")

    def test_credentials_repr_hides_the_secret(self):
        c = sv.Credentials(AK, SK, "session-token-value")
        self.assertNotIn(SK, repr(c))
        self.assertNotIn("session-token-value", repr(c))


def urllib_quote(s):
    import urllib.parse
    return urllib.parse.quote(s, safe="")


class EventStream(unittest.TestCase):
    def test_roundtrip_fed_one_byte_at_a_time(self):
        msgs = [es.bedrock_chunk(e) for e in mg.mock_events("m", 10)]
        dec, out = es.Decoder(), []
        for b in b"".join(msgs):
            out += dec.feed(bytes([b]))
        self.assertEqual(len(out), 6)
        self.assertEqual(dec.pending(), 0)
        evs = [es.chunk_event(h, p) for h, p in out]
        self.assertEqual([e["type"] for e in evs][0], "message_start")
        self.assertEqual(evs[2]["delta"]["text"], "ok")

    def test_corruption_is_detected(self):
        m = bytearray(es.bedrock_chunk({"type": "ping"}))
        m[20] ^= 0xFF
        with self.assertRaises(es.EventStreamError):
            es.Decoder().feed(bytes(m))
        p = bytearray(es.bedrock_chunk({"type": "ping"}))
        p[2] ^= 0x01
        with self.assertRaises(es.EventStreamError):
            es.Decoder().feed(bytes(p))

    def test_stream_usage_prefers_bedrock_metrics(self):
        u = mg.StreamUsage()
        u.feed(b"".join(es.bedrock_chunk(e) for e in mg.mock_events("m", 33)))
        self.assertEqual(u.result(), (33, 2, "stream-metrics"))
        u2 = mg.StreamUsage()
        u2.feed(b"".join(es.bedrock_chunk(e) for e in mg.mock_events("m", 33)[:5]))
        self.assertEqual(u2.result(), (33, 2, "stream-usage"))
        u3 = mg.StreamUsage()
        u3.feed(b"\x00\x00\x00\x10garbage-garbage-garbage")
        self.assertEqual(u3.result(), (None, None, "unknown"))
        self.assertTrue(u3.failed)


def base_conf(**over):
    c = {"region": "us-east-1", "endpoint": "http://127.0.0.1:1", "identity": "token",
         "models": {"claude-sonnet-5-5": "us.anthropic.claude-sonnet-5-5-v1:0",
                    "claude-haiku-5-5": "us.anthropic.claude-haiku-5-5-v1:0",
                    "claude-opus-5-5": "arn:aws:bedrock:us-east-1:111122223333:inference-profile/us.anthropic.claude-opus-5-5-v1:0"},
         "agents": {"agent-a": {"models": ["claude-sonnet-5-5", "claude-haiku-5-5"], "daily_tokens": 100000},
                    "agent-b": {"models": ["*"], "daily_tokens": 100000}},
         "limits": {"max_tokens": 4096}}
    c.update(over)
    return c


class Config(unittest.TestCase):
    def test_example_config_loads(self):
        c = mg.load_config(os.path.join(HERE, "config.example.json"))
        self.assertEqual(c["endpoint"], "https://bedrock-runtime.us-east-1.amazonaws.com")
        self.assertEqual(c["limits"]["refusal_status"], 400)
        self.assertEqual(mg.load_tokens(os.path.join(HERE, "tokens.example")), {sha("example-token-do-not-use"): "ops-agent"})

    def test_rejections(self):
        bad = [
            ({"region": "mars-1"}, "region"),
            ({"endpoint": "http://bedrock.example.com"}, "plain http"),
            ({"endpoint": "ftp://x"}, "endpoint"),
            ({"identity": "magic"}, "identity"),
            ({"models": {}}, "models"),
            ({"models": {"x": "not an arn/with/slashes"}}, "ARN"),
            ({"agents": {"a": {"models": ["nope"]}}}, "not in models"),
            ({"agents": {"a": {"models": ["*"], "daily_tokens": -1}}}, "daily_tokens"),
            ({"limits": {"max_tokens_mode": "maybe"}}, "max_tokens_mode"),
            ({"limits": {"refusal_status": 418}}, "refusal_status"),
            ({"limits": {"surprise": 1}}, "unknown key"),
            ({"surprise": 1}, "unknown key"),
            ({"identity": "source_ip"}, "sources is empty"),
        ]
        for over, needle in bad:
            with self.subTest(needle):
                with self.assertRaises(mg.ConfigError) as cm:
                    mg.parse_config(base_conf(**over))
                self.assertIn(needle, str(cm.exception))

    def test_plain_http_only_when_explicit(self):
        mg.parse_config(base_conf(endpoint="http://vpce.example.internal:8080", allow_plain_http=True))
        self.assertTrue(mg.parse_config(base_conf(endpoint="https://vpce-1.bedrock-runtime.us-east-1.vpce.amazonaws.com/"))[
            "endpoint"].startswith("https://vpce-1"))

    def test_agent_max_tokens_never_above_the_global_ceiling(self):
        c = mg.parse_config(base_conf(agents={"a": {"models": ["*"], "max_tokens": 999999}}))
        self.assertEqual(c["agents"]["a"]["max_tokens"], 4096)

    def test_bad_tokens_file(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "tokens")
        with open(p, "w") as fh:
            fh.write("not-a-hash agent\n")
        with self.assertRaises(mg.ConfigError):
            mg.load_tokens(p)


class ModelMapping(unittest.TestCase):
    def setUp(self):
        self.gw = mg.ModelGateway({"config": mg.parse_config(base_conf()), "tokens": {}, "mock": True})

    def test_exact_and_normalised_names(self):
        self.assertEqual(self.gw.resolve_model("agent-a", "claude-sonnet-5-5"), ("claude-sonnet-5-5", "us.anthropic.claude-sonnet-5-5-v1:0"))
        self.assertEqual(self.gw.resolve_model("agent-a", "us.anthropic.claude-sonnet-5-5")[0], "claude-sonnet-5-5")
        self.assertEqual(self.gw.resolve_model("agent-b", "eu.anthropic.claude-opus-5-5")[1],
                         "arn:aws:bedrock:us-east-1:111122223333:inference-profile/us.anthropic.claude-opus-5-5-v1:0")
        self.assertEqual(mg.normalize_model("global.anthropic.claude-haiku-5-5"), "claude-haiku-5-5")

    def test_unknown_or_not_allowed_is_refused(self):
        for agent, model, needle in (("agent-a", "us.anthropic.claude-opus-5-5", "may not use"),
                                     ("agent-b", "us.anthropic.claude-sonnet-4-5-20250929-v1:0", "not configured"),
                                     ("agent-b", "meta.llama3-70b", "not configured")):
            with self.assertRaises(mg.Refuse) as cm:
                self.gw.resolve_model(agent, model)
            self.assertIn(needle, cm.exception.reason)
            self.assertEqual(cm.exception.status, 400)


# ---------------------------------------------------------------- fake Bedrock and the gateway over HTTP

class FakeBedrock:
    """Records each request; answers per self.mode: json, stream, gated (first message, then waits), garbage."""

    def __init__(self):
        self.requests, self.mode = [], "json"
        self.gate, self.first_sent = threading.Event(), threading.Event()
        self.status = 200
        fake = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                fake.requests.append({"path": self.path, "headers": list(self.headers.items()), "body": body})
                model = self.path.split("/")[2]
                if fake.status != 200:
                    data = json.dumps({"message": "upstream says no"}).encode()
                    self.send_response(fake.status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("x-amzn-ErrorType", "ThrottlingException")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                if fake.mode == "json":
                    data = json.dumps({"id": "m", "type": "message", "role": "assistant", "content": [{"type": "text", "text": "hi"}],
                                       "usage": {"input_tokens": 40, "output_tokens": 7, "cache_read_input_tokens": 3}}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("x-amzn-RequestId", "req-1")
                    self.send_header("Set-Cookie", "must-not-pass=1")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self.send_response(200)
                self.send_header("Content-Type", mg.STREAM_TYPE)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                if fake.mode == "garbage":
                    chunks = [b"\x00\x00\x00\x30not-an-event-stream-at-all-really-not"]
                else:
                    chunks = [es.bedrock_chunk(e) for e in mg.mock_events(model, 21)]
                for i, c in enumerate(chunks):
                    self.wfile.write(b"%x\r\n" % len(c) + c + b"\r\n")
                    self.wfile.flush()
                    if i == 0 and fake.mode == "gated":
                        fake.first_sent.set()
                        fake.gate.wait(10)
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, args=(0.05,), daemon=True).start()

    def close(self):
        self.gate.set()
        self.srv.shutdown()
        self.srv.server_close()


class OverHttp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fake = FakeBedrock()
        self.addCleanup(self.fake.close)
        self.audit_path = os.path.join(self.tmp.name, "audit.jsonl")
        self.state = os.path.join(self.tmp.name, "usage.json")
        self.disable = os.path.join(self.tmp.name, "model-gateway.disable")
        self.start()

    def start(self, conf=None, environ=None, mode="auto", **extra):
        if getattr(self, "srv", None):
            self.srv.shutdown()
            self.srv.server_close()
        conf = conf or base_conf(endpoint=self.fake.url)
        creds = mg.Credentials(mode, self.tmp.name, "default", True,
                               environ if environ is not None else {"AWS_ACCESS_KEY_ID": AK, "AWS_SECRET_ACCESS_KEY": SK})
        cfg = {"config": mg.parse_config(conf), "tokens": {sha(TOKEN_A): "agent-a", sha(TOKEN_B): "agent-b"},
               "credentials": creds, "state": self.state, "audit": self.audit_path, "disable": self.disable,
               "log": False}
        cfg.update(extra)
        self.gw = mg.ModelGateway(cfg)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), mg.Handler)
        self.srv.daemon_threads = True
        self.srv.gw = self.gw
        threading.Thread(target=self.srv.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(lambda s=self.srv: (s.shutdown(), s.server_close()))
        self.port = self.srv.server_address[1]

    def call(self, path="/model/claude-sonnet-5-5/invoke", body=None, token=TOKEN_A, headers=None, method="POST"):
        if body is None:
            body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 100,
                    "messages": [{"role": "user", "content": PROMPT_MARKER}]}
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        h = {"Content-Type": "application/json"}
        if token:
            h[mg.TOKEN_HEADER] = token
        h.update(headers or {})
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body=data if method == "POST" else None, headers=h)
        r = c.getresponse()
        out = r.read()
        c.close()
        return r.status, dict((k.lower(), v) for k, v in r.getheaders()), out

    def events(self):
        if not os.path.exists(self.audit_path):
            return []
        with open(self.audit_path) as fh:
            return [json.loads(x) for x in fh]

    # -- paths
    def test_only_the_two_invoke_paths_are_allowed(self):
        for method, path in (("GET", "/inference-profiles?type=SYSTEM_DEFINED"), ("POST", "/model/claude-sonnet-5-5/converse"),
                             ("POST", "/model/claude-sonnet-5-5/invoke?x=1"), ("POST", "/foundation-models"),
                             ("POST", "/model/a/b/invoke"), ("GET", "/model/claude-sonnet-5-5/invoke")):
            st, h, data = self.call(path, method=method)
            self.assertEqual(st, 404, path)
            self.assertIn("path not allowed", json.loads(data)["reason"])
            self.assertEqual(h["x-amzn-errortype"], "ResourceNotFoundException")
        self.assertEqual(self.call(method="PUT")[0], 405)
        self.assertEqual(self.fake.requests, [])
        self.assertEqual(len(self.events()), 7)
        self.assertTrue(all(e["decision"] == "refuse" for e in self.events()))

    def test_healthz_without_auth(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("GET", "/healthz")
        r = c.getresponse()
        self.assertEqual((r.status, json.loads(r.read())["ok"]), (200, True))

    # -- mapping, signing, header stripping
    def test_forwarded_request_is_mapped_signed_and_stripped(self):
        st, h, data = self.call("/model/us.anthropic.claude-sonnet-5-5/invoke", headers={
            "Authorization": "Bearer agent-supplied", "X-Amz-Security-Token": "agent-session", "X-Amz-Date": "20000101T000000Z",
            "x-amz-content-sha256": "UNSIGNED", "X-Api-Key": "k", "anthropic-beta": "x", "Cookie": "c=1",
            "X-Amzn-Bedrock-GuardrailIdentifier": "agent-chosen", "Accept": "application/json"})
        self.assertEqual(st, 200, data)
        self.assertEqual(json.loads(data)["content"][0]["text"], "hi")
        self.assertNotIn("set-cookie", h)
        self.assertEqual(h["x-amzn-requestid"], "req-1")
        (req,) = self.fake.requests
        self.assertEqual(req["path"], "/model/us.anthropic.claude-sonnet-5-5-v1%3A0/invoke")
        names = [k.lower() for k, _ in req["headers"]]
        for gone in ("x-determinity-token", "x-amz-security-token", "x-amz-content-sha256", "x-api-key", "anthropic-beta",
                     "cookie", "x-amzn-bedrock-guardrailidentifier"):
            self.assertNotIn(gone, names)
        hd = dict((k.lower(), v) for k, v in req["headers"])
        self.assertNotIn("agent-supplied", hd["authorization"])
        self.assertTrue(hd["authorization"].startswith("AWS4-HMAC-SHA256 Credential=%s/" % AK))
        self.assertIn("/us-east-1/bedrock/aws4_request", hd["authorization"])
        self.assertNotEqual(hd["x-amz-date"], "20000101T000000Z")
        self.assertEqual(json.loads(req["body"])["messages"][0]["content"], PROMPT_MARKER)
        self.assertSignatureValid(req)

    def assertSignatureValid(self, req, token=None):
        hd = dict((k.lower(), v) for k, v in req["headers"])
        auth = hd["authorization"]
        signed = auth.split("SignedHeaders=")[1].split(",")[0].split(";")
        self.assertIn("host", signed)
        self.assertIn("x-amz-date", signed)
        hdrs = [(n, hd[n]) for n in signed if n not in ("x-amz-date", "x-amz-security-token")]
        creds = sv.Credentials(AK, SK, hd.get("x-amz-security-token") or token)
        out, _ = sv.sign("POST", req["path"], "", hdrs, req["body"], creds, "us-east-1", "bedrock", amz_date=hd["x-amz-date"])
        self.assertEqual(dict((k.lower(), v) for k, v in out)["authorization"], auth)

    def test_session_token_is_signed(self):
        self.start(environ={"AWS_ACCESS_KEY_ID": AK, "AWS_SECRET_ACCESS_KEY": SK, "AWS_SESSION_TOKEN": "sess-tok"})
        self.assertEqual(self.call()[0], 200)
        req = self.fake.requests[0]
        hd = dict((k.lower(), v) for k, v in req["headers"])
        self.assertEqual(hd["x-amz-security-token"], "sess-tok")
        self.assertIn("x-amz-security-token", hd["authorization"])
        self.assertSignatureValid(req)

    def test_bedrock_api_key_mode(self):
        self.start(environ={"AWS_BEARER_TOKEN_BEDROCK": "bedrock-api-key-value"})
        self.assertEqual(self.call()[0], 200)
        hd = dict((k.lower(), v) for k, v in self.fake.requests[0]["headers"])
        self.assertEqual(hd["authorization"], "Bearer bedrock-api-key-value")
        self.assertNotIn("x-amz-date", hd)

    def test_credentials_file_profile_and_strict_mode(self):
        p = os.path.join(self.tmp.name, "aws-credentials")
        with open(p, "w") as fh:
            fh.write("[default]\naws_access_key_id = WRONG\naws_secret_access_key = WRONG\n\n"
                     "[bedrock]\naws_access_key_id = %s\naws_secret_access_key = %s\n" % (AK, SK))
        os.chmod(p, 0o600)
        self.start(environ={}, mode="file")
        self.gw.creds.profile = "bedrock"
        self.assertEqual(self.call()[0], 200)
        self.assertSignatureValid(self.fake.requests[0])
        os.chmod(p, 0o644)
        st, _, data = self.call()
        self.assertEqual(st, 503)
        self.assertIn("0600", json.loads(data)["reason"])
        self.assertEqual(self.events()[-1]["decision"], "error")

    def test_no_credentials_is_503_and_nothing_is_sent(self):
        self.start(environ={})
        st, _, data = self.call()
        self.assertEqual(st, 503)
        self.assertIn("no AWS credential", json.loads(data)["reason"])
        self.assertEqual(self.fake.requests, [])

    def test_guardrail_from_config(self):
        self.start(conf=base_conf(endpoint=self.fake.url, guardrail={"identifier": "gr-1", "version": "3"}))
        self.call()
        hd = dict((k.lower(), v) for k, v in self.fake.requests[0]["headers"])
        self.assertEqual((hd["x-amzn-bedrock-guardrailidentifier"], hd["x-amzn-bedrock-guardrailversion"]), ("gr-1", "3"))
        self.assertSignatureValid(self.fake.requests[0])

    # -- policy
    def test_model_not_allowed_is_refused_and_audited(self):
        st, h, data = self.call("/model/us.anthropic.claude-opus-5-5/invoke")
        self.assertEqual(st, 400)
        self.assertEqual(h["x-should-retry"], "false")
        self.assertIn("may not use model claude-opus-5-5", json.loads(data)["message"])
        self.assertEqual(self.fake.requests, [])
        ev = self.events()[-1]
        self.assertEqual((ev["decision"], ev["agent"], ev["detail"]["path_model"]), ("refuse", "agent-a", "us.anthropic.claude-opus-5-5"))
        self.start(conf=base_conf(endpoint=self.fake.url, limits={"max_tokens": 4096, "refusal_status": 403}))
        self.assertEqual(self.call("/model/us.anthropic.claude-opus-5-5/invoke")[0], 403)

    def test_max_tokens_clamped_or_refused(self):
        body = {"max_tokens": 128000, "thinking": {"type": "enabled", "budget_tokens": 10000}, "messages": []}
        self.assertEqual(self.call(body=body)[0], 200)
        sent = json.loads(self.fake.requests[0]["body"])
        self.assertEqual((sent["max_tokens"], sent["thinking"]["budget_tokens"]), (4096, 4095))
        self.assertEqual(self.events()[-1]["detail"]["max_tokens_requested"], 128000)
        self.start(conf=base_conf(endpoint=self.fake.url, limits={"max_tokens": 4096, "max_tokens_mode": "refuse"}))
        st, _, data = self.call(body=body)
        self.assertEqual(st, 400)
        self.assertIn("over the ceiling", json.loads(data)["reason"])
        for bad in ({"messages": []}, {"max_tokens": "10"}, [1, 2]):
            self.assertEqual(self.call(body=bad)[0], 400)
        self.assertEqual(self.call(body=b"not json")[0], 400)

    def test_body_size_limit(self):
        self.start(conf=base_conf(endpoint=self.fake.url, limits={"max_tokens": 4096, "max_body_bytes": 2048}))
        st, h, data = self.call(body={"max_tokens": 10, "messages": [{"role": "user", "content": "x" * 5000}]})
        self.assertEqual(st, 413)
        self.assertEqual(self.fake.requests, [])

    def test_daily_token_budget(self):
        self.start(conf=base_conf(endpoint=self.fake.url, agents={"agent-a": {"models": ["*"], "daily_tokens": 60}}))
        self.assertEqual(self.call()[0], 200)          # 40 + 3 cached + 7 = 50 tokens
        self.assertEqual(self.gw.budget.usage("agent-a")["tokens"], 50)
        self.assertEqual(self.call()[0], 200)          # 50 < 60: allowed, now 100
        st, _, data = self.call()
        self.assertEqual(st, 400)
        self.assertIn("daily token budget exhausted (100 of 60", json.loads(data)["reason"])
        self.assertEqual(len(self.fake.requests), 2)
        # persisted: a restart keeps the day's usage
        self.start(conf=base_conf(endpoint=self.fake.url, agents={"agent-a": {"models": ["*"], "daily_tokens": 60}}))
        self.assertEqual(self.call()[0], 400)
        with open(self.state) as fh:
            self.assertEqual(json.load(fh)["agents"]["agent-a"]["requests"], 2)

    def test_daily_request_budget(self):
        self.start(conf=base_conf(endpoint=self.fake.url, agents={"agent-a": {"models": ["*"], "daily_requests": 1}}))
        self.assertEqual(self.call()[0], 200)
        self.assertIn("request budget", json.loads(self.call()[2])["reason"])

    def test_unparsed_stream_is_charged_max_tokens(self):
        self.fake.mode = "garbage"
        st, _, data = self.call("/model/claude-sonnet-5-5/invoke-with-response-stream")
        self.assertEqual(st, 200)
        self.assertTrue(data.startswith(b"\x00\x00\x00\x30not-an-event-stream"))
        ev = self.events()[-1]
        self.assertEqual((ev["detail"]["usage_source"], ev["detail"]["charged_tokens"]), ("unknown", 100))
        self.assertEqual(self.gw.budget.usage("agent-a")["unparsed"], 1)

    def test_upstream_error_passes_through_and_charges_nothing(self):
        self.fake.status = 429
        st, h, data = self.call()
        self.assertEqual((st, h["x-amzn-errortype"]), (429, "ThrottlingException"))
        self.assertEqual(json.loads(data)["message"], "upstream says no")
        self.assertEqual(self.gw.budget.usage("agent-a")["tokens"], 0)
        self.assertEqual(self.events()[-1]["upstream_status"], 429)

    def test_upstream_unreachable(self):
        port = socket.socket()
        port.bind(("127.0.0.1", 0))
        dead = "http://127.0.0.1:%d" % port.getsockname()[1]
        port.close()
        self.start(conf=base_conf(endpoint=dead))
        st, _, data = self.call()
        self.assertEqual(st, 502)
        self.assertEqual(self.events()[-1]["decision"], "error")

    def test_kill_switch(self):
        open(self.disable, "w").close()
        st, _, data = self.call()
        self.assertEqual(st, 400)
        self.assertIn("kill switch", json.loads(data)["reason"])
        self.assertEqual(self.call(token=None)[0], 400)   # refused before identity
        self.assertEqual(self.fake.requests, [])
        os.remove(self.disable)
        self.assertEqual(self.call()[0], 200)

    # -- identity
    def test_identity(self):
        self.assertEqual(self.call(token=None)[0], 401)
        self.assertEqual(self.call(token="wrong")[0], 401)
        self.assertEqual(self.call(token=None, headers={"Authorization": "Bearer " + TOKEN_A})[0], 200)
        evs = self.events()
        self.assertEqual([e["actor"] for e in evs], ["unauthenticated", "unauthenticated", "agent:agent-a"])

    def test_source_ip_identity(self):
        agents = {"agent-a": {"models": ["*"], "sources": ["127.0.0.1"]}, "agent-b": {"models": ["*"], "sources": ["10.9.9.9"]}}
        self.start(conf=base_conf(endpoint=self.fake.url, identity="source_ip", agents=agents))
        self.assertEqual(self.call(token=None)[0], 200)
        self.start(conf=base_conf(endpoint=self.fake.url, identity="token+source_ip", agents=agents))
        self.assertEqual(self.call(token=TOKEN_A)[0], 200)
        st, _, data = self.call(token=TOKEN_B)
        self.assertEqual(st, 401)
        self.assertIn("different agents", json.loads(data)["reason"])

    # -- streaming
    def test_stream_is_delivered_before_upstream_finishes(self):
        self.fake.mode = "gated"
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("POST", "/model/us.anthropic.claude-haiku-5-5/invoke-with-response-stream",
                  body=json.dumps({"max_tokens": 50, "messages": []}).encode(),
                  headers={mg.TOKEN_HEADER: TOKEN_A, "Content-Type": "application/json", "Accept": mg.STREAM_TYPE})
        r = c.getresponse()
        self.assertEqual(r.status, 200)
        self.assertEqual(r.getheader("Content-Type"), mg.STREAM_TYPE)
        self.assertEqual(r.getheader("Transfer-Encoding"), "chunked")
        self.assertTrue(self.fake.first_sent.wait(5))
        dec, got = es.Decoder(), []
        while not got:
            got = dec.feed(r.read1(65536))
        self.assertFalse(self.fake.gate.is_set(), "the first event arrived while the upstream was still held")
        self.assertEqual(es.chunk_event(*got[0])["type"], "message_start")
        self.fake.gate.set()
        rest = r.read()
        got += dec.feed(rest)
        c.close()
        self.assertEqual([es.chunk_event(h, p)["type"] for h, p in got][-1], "message_stop")
        self.assertEqual(len(got), 6)
        time.sleep(0.2)
        ev = self.events()[-1]
        self.assertEqual((ev["detail"]["input_tokens"], ev["detail"]["output_tokens"], ev["detail"]["usage_source"]),
                         (21, 2, "stream-metrics"))
        self.assertEqual(ev["action"], "invoke-stream us.anthropic.claude-haiku-5-5")
        self.assertEqual(self.gw.budget.usage("agent-a")["tokens"], 23)

    def test_mock_upstream_answers_like_bedrock(self):
        self.start(mock=True, credentials=mg.Credentials("auto", "", "default", True, {}))
        st, h, data = self.call("/model/claude-sonnet-5-5/invoke-with-response-stream")
        self.assertEqual((st, h["content-type"]), (200, mg.STREAM_TYPE))
        evs = [es.chunk_event(a, b) for a, b in es.Decoder().feed(data)]
        self.assertEqual(evs[0]["message"]["model"], "us.anthropic.claude-sonnet-5-5-v1:0")
        self.assertEqual("".join(e["delta"]["text"] for e in evs if e["type"] == "content_block_delta"), "ok")
        st, _, data = self.call()
        self.assertEqual(json.loads(data)["content"][0]["text"], "ok")
        self.assertEqual(self.fake.requests, [])

    # -- audit
    def test_audit_chain_verifies_and_holds_no_content(self):
        self.call()
        self.call("/model/us.anthropic.claude-opus-5-5/invoke")
        self.call(token="wrong")
        self.call("/nope", method="GET")
        r = subprocess.run([sys.executable, "-I", VERIFY, self.audit_path], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("OK: 4 events", r.stdout)
        with open(self.audit_path) as fh:
            text = fh.read()
        self.assertNotIn(PROMPT_MARKER, text)
        self.assertNotIn(TOKEN_A, text)
        self.assertNotIn(SK, text)
        ev = self.events()[0]
        self.assertEqual((ev["component"], ev["decision"], ev["upstream_status"], ev["params_sha256"]),
                         ("model-gateway", "allow", 200, None))
        for k in ("path_model", "model", "latency_ms", "request_bytes", "response_bytes", "input_tokens", "output_tokens"):
            self.assertIn(k, ev["detail"])
        self.assertEqual((ev["detail"]["input_tokens"], ev["detail"]["output_tokens"], ev["detail"]["usage_source"]), (43, 7, "body"))

    def test_body_sha256_only_with_the_flag(self):
        self.start(audit_body_sha256=True)
        body = {"max_tokens": 5, "messages": []}
        self.call(body=body)
        self.assertEqual(self.events()[-1]["params_sha256"], hashlib.sha256(json.dumps(body).encode()).hexdigest())

    def test_broken_audit_refuses_until_it_can_write(self):
        self.call()
        with open(self.audit_path, "a") as fh:
            fh.write("garbage without newline")
        self.assertEqual(self.call()[0], 200)          # answered; its audit write fails
        self.assertTrue(self.gw.audit_broken)
        st, _, data = self.call()
        self.assertEqual(st, 503)
        self.assertIn("audit", json.loads(data)["reason"])
        self.assertEqual(len(self.fake.requests), 2)


class Cli(unittest.TestCase):
    def run_mg(self, args, env, stdin=None):
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "model_gateway.py")] + args,
                              env=dict(os.environ, **env), input=stdin, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, universal_newlines=True)

    def test_hash_token(self):
        r = self.run_mg(["--hash-token", "--agent", "ops-agent"], {}, "example-token-do-not-use\n")
        self.assertEqual(r.stdout.strip(), "%s  ops-agent" % sha("example-token-do-not-use"))

    def test_check(self):
        d = tempfile.mkdtemp()
        env = {"MODEL_GATEWAY_CONFIG": os.path.join(HERE, "config.example.json"),
               "MODEL_GATEWAY_TOKENS": os.path.join(HERE, "tokens.example"), "MODEL_GATEWAY_CREDS": d,
               "MODEL_GATEWAY_AUDIT": os.path.join(d, "a.jsonl"), "AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "",
               "AWS_BEARER_TOKEN_BEDROCK": "", "AWS_SHARED_CREDENTIALS_FILE": ""}
        r = self.run_mg(["--check"], env)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("no AWS credential", r.stdout)
        self.assertIn("agent docs-agent has no token", r.stdout)
        p = os.path.join(d, "bedrock-api-key")
        with open(p, "w") as fh:
            fh.write("placeholder")
        os.chmod(p, 0o600)
        r = self.run_mg(["--check"], env)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("credential: Bedrock API key", r.stdout)
        self.assertIn("models: 4, agents: 2, tokens: 1", r.stdout)
        self.assertNotIn("placeholder", r.stdout)
        os.chmod(p, 0o644)
        r = self.run_mg(["--check"], env)
        self.assertEqual(r.returncode, 1)
        self.assertIn("0600", r.stdout)
        self.assertEqual(self.run_mg(["--check", "--mock-upstream"], env).returncode, 0)


if __name__ == "__main__":
    unittest.main()
