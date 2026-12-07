#!/usr/bin/env python3
"""gateway: deterministic egress gateway for agent containers (v2).

The gateway is the only holder of credentials for agents. Agents hold no device, account or third-party API
credentials; each agent is identified by its own gateway token (or its container source address on the agent bridge,
or both). It calls `POST /act/<action>` with JSON params and the gateway checks

  identity -> ACL (agent may call this action) -> data class (agent cleared for it) -> action enabled
  -> param validation (regex per param, list items and flags for exec actions, pluggable validators such as the
     SQL policy) -> for kind=write: approval(s) this gateway raised, answered by a person who is neither the
     gateway's own Trinity account nor the requesting agent, exact option, unexpired, single use
  -> rate limits (per action, per agent, per agent and action) -> precheck predicates (writes, right before acting)

then either builds the upstream HTTP request from the action template and injects the credential from a file only
the gateway can read (type "http"), or runs one CLI from an argv template with gateway-held credential files, never
through a shell (type "exec"). Every response passes the action's response filter (redaction of credential-shaped
values and of the gateway's own credentials, JSON field drop/keep lists, size caps) before the agent sees it.
Redirects are never followed (they could carry the credential elsewhere).

  POST /plan/<action>  body: {"params": {...}}. Validates identity, ACL, data class and params; for a write action
                       it evaluates the precheck, then the GATEWAY raises the operator-queue ask(s) itself and returns
                       {"plan_id": ...}.
  POST /act/<action>   body: {"params": {...}, "plan_id": "..."}  (plan_id: writes only)
                       (a flat object {"lat": "1", ...} is also accepted when it has no "params" key)
  GET  /healthz        "ok", no auth

Approval. The person approving reads text the gateway wrote, never text the agent wrote: the ask's title and
question come from the action's `describe` and `effect` lines and the exact validated params, which are also stored
in the ask's structured context. The gateway records, in its own plans file, the plan id, agent, action, sha256 of the
canonical action+params, the queue item id(s) it got back and the exact title and question. On the write call it
re-reads every item and requires: same agent, same item id and request id, type approval, title and question still
equal to what it wrote, status responded or acknowledged, the response exactly the approving option, not expired,
an answerer recorded who is not the gateway's own account and not the requesting agent (and, with
approvals_required: 2, two different answerers), plan not expired, and a plan hash equal to the call's action and
params. The plan id and item ids are burned (used.json, fsynced) before the upstream call, so a failed write still
needs a new plan. Ids are normalised to one canonical string before any lookup or ledger check.

Fails closed: Trinity unreachable, ledger unwritable, credential file missing, audit log unwritable for a write ->
refusal. Kill switch: the file GATEWAY_DISABLE refuses every write; reads keep working. Logs one line per call:
agent, action, decision, status. Never tokens or credentials, and no param values for actions marked "sensitive".
Audit log (GATEWAY_AUDIT, on by default when started from the command line; "off" disables): every request and
decision is appended, hash-chained and fsynced, through lib/audit.py. Secret params never leave the gateway.
Flags: --dry-run, --check, --hash (see --help). Clients: bin/gw (exit 0 ok, 1 upstream error, 2 refused, 3 unreachable).
"""
import argparse
import hashlib
import hmac
import importlib.util
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.realpath(__file__))


def _module_dir():
    """Where the policy modules are: beside this file (a checkout, the container image), else
    $DETERMINITY_LIB/gateway or /usr/local/lib/determinity/gateway (installed by install.sh)."""
    for d in (HERE, os.path.join(os.environ.get("DETERMINITY_LIB") or "", "gateway"), "/usr/local/lib/determinity/gateway"):
        if d and os.path.isfile(os.path.join(d, "gw_exec.py")):
            return d
    return HERE


MODDIR = _module_dir()
if MODDIR not in sys.path:
    sys.path.insert(0, MODDIR)  # python3 -I does not add the script's directory
import gw_exec  # noqa: E402
import gw_filters  # noqa: E402
import gw_kubectl  # noqa: E402
import gw_predicates  # noqa: E402
import gw_schema  # noqa: E402
import gw_sql  # noqa: E402

ENV = os.environ.get
MAX_REQUEST = int(ENV("GATEWAY_MAX_REQUEST", str(64 * 1024)))
MAX_RESPONSE = int(ENV("GATEWAY_MAX_RESPONSE", str(1024 * 1024)))
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,256}")
TITLE_MAX = 120  # the platform caps an ask title at 120 characters
QUESTION_MAX = 3500
APPROVE_OPTION = ENV("GATEWAY_APPROVE_OPTION", "Approve")
DENY_OPTION = "Deny"
TEMPLATE_RE = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
DATA_CLASSES = ("metadata", "internal", "business", "tenant")
DEFAULT_DATA_CLASS = "internal"
DEFAULT_CLEARANCE = ("metadata", "internal")  # business and tenant data: only when an agent is cleared explicitly
IDENTITY_MODES = ("token", "source_ip", "token+source_ip")
SCHEMAS = {"actions": os.path.join(MODDIR, "actions.schema.json"), "acl": os.path.join(MODDIR, "acl.schema.json")}


class Refuse(Exception):
    error = "refused"

    def __init__(self, status, reason):
        super().__init__(reason)
        self.status, self.reason = status, reason


class Unavailable(Refuse):
    """Something the gateway depends on could not be reached (upstream, Trinity, the command). Fails closed like a
    refusal; reported as {"error": "unavailable"} so a client can tell an outage from a policy decision."""
    error = "unavailable"


# ---- validators (pluggable per param: "validate": {"<name>": {policy}}) ----------------------------------
def _sql_validator(value, policy):
    try:
        return gw_sql.check(value, policy)
    except gw_sql.SqlPolicyError as exc:
        raise ValueError(str(exc))


BUILTIN_VALIDATORS = {"sql": _sql_validator}


def _kubectl_validator(params, policy):
    try:
        return gw_kubectl.check_params(params, policy)
    except gw_kubectl.KubectlPolicyError as exc:
        raise ValueError(str(exc))


# Action-level validators ("validate" next to "params"): they see every validated param at once, run after the
# per-param checks and may return rewritten params (the kubectl policy appends log caps). Built in only.
ACTION_VALIDATORS = {"kubectl": _kubectl_validator}
ACTION_POLICY_CHECKS = {"kubectl": gw_kubectl.validate_policy}


def load_validators(directory=None):
    """Built-in validators plus <directory>/<name>.py modules exposing check(value, policy) -> value (raise
    ValueError to refuse). The directory must be part of the gateway's root-owned config, never agent-writable."""
    out = dict(BUILTIN_VALIDATORS)
    if directory and os.path.isdir(directory):
        for fn in sorted(os.listdir(directory)):
            name = fn[:-3]
            if fn.endswith(".py") and re.fullmatch(r"[a-z][a-z0-9_]{0,31}", name) and name not in out:
                spec = importlib.util.spec_from_file_location("gw_validator_" + name, os.path.join(directory, fn))
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                out[name] = mod.check
    return out


# ---- config -----------------------------------------------------------------------
def load_tokens(path):
    """File of '<sha256 hex>  <agent>' lines (same format as the GitHub broker)."""
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if line:
                digest, agent = line.split()[:2]
                if re.fullmatch(r"[0-9a-f]{64}", digest):
                    out[digest] = agent
    return out


def lookup_agent(tokens, raw):
    if not raw:
        return None
    digest = hashlib.sha256(raw.encode()).hexdigest()
    found = None
    for known, agent in tokens.items():  # no early exit: constant work per call
        if hmac.compare_digest(known, digest):
            found = agent
    return found


def _placeholders(obj):
    """Every {param} used anywhere inside a JSON-like template."""
    if isinstance(obj, str):
        return set(TEMPLATE_RE.findall(obj))
    if isinstance(obj, dict):
        return set().union(*[_placeholders(v) for v in obj.values()]) if obj else set()
    if isinstance(obj, list):
        return set().union(*[_placeholders(v) for v in obj]) if obj else set()
    return set()


def load_actions(path, validators=None):
    """Read and validate the action catalogue; raises ValueError on any malformed entry."""
    validators = BUILTIN_VALIDATORS if validators is None else validators
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise ValueError("the action catalogue must be a JSON object")
    actions = {}
    for name, a in raw.items():
        if name.startswith("_"):
            continue  # comment keys
        if not NAME_RE.fullmatch(name):
            raise ValueError("bad action name %r" % name)
        if not isinstance(a, dict):
            raise ValueError("%s: must be an object" % name)
        if a.get("kind") not in ("read", "write"):
            raise ValueError("%s: kind must be read or write" % name)
        typ = a.setdefault("type", "http")
        if typ not in ("http", "exec"):
            raise ValueError("%s: type must be http or exec" % name)
        if a.setdefault("data_class", DEFAULT_DATA_CLASS) not in DATA_CLASSES:
            raise ValueError("%s: data_class must be one of %s" % (name, ", ".join(DATA_CLASSES)))
        if not isinstance(a.get("enabled", True), bool):
            raise ValueError("%s: enabled must be true or false" % name)
        params = a.get("params", {})
        if not isinstance(params, dict):
            raise ValueError("%s: params must be an object" % name)
        for p, spec in params.items():
            if not re.fullmatch(r"[a-z_][a-z0-9_]*", p):
                raise ValueError("%s: bad param name %r" % (name, p))
            ptype = spec.get("type", "string")
            if ptype == "list":
                if typ != "exec":
                    raise ValueError("%s: param %s: list params are for exec actions" % (name, p))
                re.compile(spec.get("item_pattern", "x"))
                for rx in spec.get("deny_patterns", []):
                    re.compile(rx)
            elif ptype == "string":
                re.compile(spec["pattern"])
            else:
                raise ValueError("%s: param %s: type must be string or list" % (name, p))
            if not isinstance(spec.get("secret", False), bool):
                raise ValueError("%s: param %s: secret must be true or false" % (name, p))
            if not isinstance(spec.get("redact", False), bool) or (spec.get("redact") and ptype != "string"):
                raise ValueError("%s: param %s: redact must be true or false, on a string param" % (name, p))
            for vname, policy in (spec.get("validate") or {}).items():
                if vname not in validators:
                    raise ValueError("%s: param %s: unknown validator %r" % (name, p, vname))
                if vname == "sql":
                    if not policy.get("relations"):
                        raise ValueError("%s: param %s: the sql validator needs a non-empty relations allowlist" % (name, p))
                    gw_sql._parse_allow(policy["relations"])
        if typ == "http":
            if a.get("method", "").upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                raise ValueError("%s: unsupported method" % name)
            if not re.match(r"https?://", a.get("url", "")):
                raise ValueError("%s: url must be http(s)" % name)
            if a["kind"] == "read" and a["method"].upper() != "GET" and "body" not in a:
                raise ValueError("%s: a read action must use GET, or name a fixed body template" % name)
            for p in TEMPLATE_RE.findall(a["url"]) + sorted(_placeholders(a.get("body"))):
                if p not in params:
                    raise ValueError("%s: url or body uses {%s} which is not an allowed param" % (name, p))
            for k in ("argv", "env", "caps"):
                if k in a:
                    raise ValueError("%s: %s is for exec actions" % (name, k))
            a["method"] = a["method"].upper()
        else:
            argv = a.get("argv")
            if not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
                raise ValueError("%s: exec actions need argv, a list of strings" % name)
            if not argv[0].startswith("/") or TEMPLATE_RE.search(argv[0]) or "{cred" in argv[0]:
                raise ValueError("%s: argv[0] must be a fixed absolute path" % name)
            for k in ("url", "method", "body", "credential", "headers"):
                if k in a:
                    raise ValueError("%s: %s is for http actions" % (name, k))
            for el in argv:
                if "{credval:" in el:
                    raise ValueError("%s: {credval:...} may only be used in env (argv is visible to other processes)" % name)
                rest = gw_exec.CRED_RE.sub("", el)
                for p in TEMPLATE_RE.findall(rest):
                    if p not in params:
                        raise ValueError("%s: argv uses {%s} which is not an allowed param" % (name, p))
                    if params[p].get("type") == "list" and not TEMPLATE_RE.fullmatch(el):
                        raise ValueError("%s: list param {%s} must be a whole argv element" % (name, p))
                if re.search(r"\{(?![a-z_][a-z0-9_]*\})", rest):
                    raise ValueError("%s: argv element %r has a malformed placeholder" % (name, el))
        av = a.get("validate")
        if av is not None:
            if not isinstance(av, dict) or not av:
                raise ValueError("%s: validate must be a non-empty object" % name)
            for vname, policy in av.items():
                if vname not in ACTION_VALIDATORS:
                    raise ValueError("%s: unknown action validator %r" % (name, vname))
                ACTION_POLICY_CHECKS[vname](policy, a)
        cred = a.get("credential")
        if cred is not None:
            bp = cred.get("by_param")
            if bp is None and not NAME_RE.fullmatch(str(cred.get("ref", ""))):
                raise ValueError("%s: credential.ref must be a plain file name" % name)
            if "ref" in cred and not NAME_RE.fullmatch(str(cred["ref"])):
                raise ValueError("%s: credential.ref must be a plain file name" % name)
            if bp is not None:
                if not isinstance(bp, dict) or bp.get("param") not in params or \
                        params[bp["param"]].get("type", "string") != "string":
                    raise ValueError("%s: credential.by_param.param must name a string param" % name)
                refs = bp.get("refs")
                if not isinstance(refs, dict) or not refs or not all(NAME_RE.fullmatch(str(v)) for v in refs.values()):
                    raise ValueError("%s: credential.by_param.refs must map param values to plain file names" % name)
        describe = a.get("describe", "")
        if not isinstance(describe, str) or not isinstance(a.get("effect", ""), str):
            raise ValueError("%s: describe and effect must be strings" % name)
        for p in TEMPLATE_RE.findall(describe):
            if p not in params:
                raise ValueError("%s: describe uses {%s} which is not an allowed param" % (name, p))
        n = a.get("approvals_required", 1)
        if isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= 3:
            raise ValueError("%s: approvals_required must be 0, 1, 2 or 3" % name)
        if n == 0 and a["kind"] == "write" and not (a.get("once_per") and a.get("precheck") and a.get("max_per_hour")):
            raise ValueError("%s: approvals_required 0 (a bounded write with no person in the loop) needs once_per, "
                             "precheck and max_per_hour" % name)
        if a["kind"] == "read":
            for k in ("approvals_required", "once_per", "precheck"):
                if k in a:
                    raise ValueError("%s: %s applies to write actions only" % (name, k))
        for p in TEMPLATE_RE.findall(a.get("once_per", "")):
            if p not in params:
                raise ValueError("%s: once_per uses {%s} which is not an allowed param" % (name, p))
        resp = a.get("response", {})
        if not isinstance(resp, dict):
            raise ValueError("%s: response must be an object" % name)
        actions[name] = a
    for name, a in actions.items():  # second pass: references between actions
        pcs = a.get("precheck")
        if pcs is None:
            continue
        if isinstance(pcs, dict):
            pcs = [pcs]
        if not isinstance(pcs, list) or not pcs or not all(isinstance(pc, dict) for pc in pcs):
            raise ValueError("%s: precheck must be an object or a non-empty list of objects" % name)
        for pc in pcs:
            ref = actions.get(pc.get("action"))
            if ref is None or ref["kind"] != "read":
                raise ValueError("%s: precheck.action must name a read action in this catalogue" % name)
            if ref.get("precheck"):
                raise ValueError("%s: a precheck read may not have its own precheck" % name)
            for k, v in (pc.get("params") or {}).items():
                if k not in ref.get("params", {}):
                    raise ValueError("%s: precheck param %s is not a param of %s" % (name, k, pc["action"]))
                for p in TEMPLATE_RE.findall(str(v)):
                    if p not in a.get("params", {}):
                        raise ValueError("%s: precheck uses {%s} which is not a param of this action" % (name, p))
            preds = pc.get("predicates")
            if not isinstance(preds, list) or not preds:
                raise ValueError("%s: precheck.predicates must be a non-empty list" % name)
            for pr in preds:
                gw_predicates.validate(pr, "%s: precheck predicate" % name)
    return actions


def load_acl(path):
    """Two forms. Legacy: {"agent": ["action", ...]}. v2: {"agents": {"agent": {"actions": [...], "clearance":
    ["metadata", "internal"], "sources": ["172.28.0.10"], "trinity_principals": ["..."], "rate": {"per_minute": 30},
    "action_rate": {"<action>": {"per_hour": 10}}}}}. Returns (acl: agent -> list of actions, profiles: agent -> dict)."""
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise ValueError("acl must be a JSON object")
    acl, profiles = {}, {}
    if "agents" in raw and isinstance(raw["agents"], dict):
        items = raw["agents"].items()
    else:
        items = ((k, {"actions": v}) for k, v in raw.items() if not k.startswith("_"))
    for agent, prof in items:
        if not NAME_RE.fullmatch(agent) or not isinstance(prof, dict) or not isinstance(prof.get("actions"), list):
            raise ValueError("acl: bad entry for %r" % agent)
        acl[agent] = list(prof["actions"])
        clearance = prof.get("clearance", list(DEFAULT_CLEARANCE))
        if not isinstance(clearance, list) or any(c not in DATA_CLASSES for c in clearance):
            raise ValueError("acl: %s: clearance must list data classes (%s)" % (agent, ", ".join(DATA_CLASSES)))
        profiles[agent] = {"clearance": set(clearance), "sources": [str(s) for s in prof.get("sources", [])],
                           "trinity_principals": {str(p).strip().lower() for p in prof.get("trinity_principals", [])},
                           "rate": prof.get("rate") or {}, "action_rate": prof.get("action_rate") or {}}
    return acl, profiles


class RateWindow:
    """Sliding windows per key."""

    def __init__(self):
        self.hits, self.lock = {}, threading.Lock()

    def take(self, key, limit, window=3600):
        now = time.time()
        with self.lock:
            q = self.hits.setdefault((key, window), deque())
            while q and q[0] < now - window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True


# ---- request logic ----------------------------------------------------------------
def _canon_value(v):
    return [str(x) for x in v] if isinstance(v, list) else str(v)


def plan_hash(action, params):
    """sha256 of the canonical JSON of the action name and its validated params (values as strings)."""
    canon = json.dumps({"action": action, "params": {k: _canon_value(v) for k, v in params.items()}},
                       sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()


def canon_id(value):
    """One canonical string per id, or None. '12', 12, ' 12 ' and '012' all become '12', so one
    approval cannot be spent twice through different spellings. Booleans, floats and anything
    else that is not a string or an int are not ids."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    text = str(value).strip().lower()
    if text.isascii() and text.isdigit():
        text = text.lstrip("0") or "0"
    return text if ID_RE.fullmatch(text) else None


def _plain(value):
    """Text that cannot hide anything: JSON string escaping, quotes dropped (a list is shown as JSON)."""
    if isinstance(value, list):
        return json.dumps(value)
    return json.dumps(str(value))[1:-1]


SECRET_SHOWN = "(secret, not shown)"


def secret_params(action):
    """Names of the params whose values must not reach Trinity, its database or any channel an ask goes to:
    those marked "secret": true; for a "sensitive" action that marks none, every param."""
    spec = action.get("params", {})
    marked = {p for p, s in spec.items() if s.get("secret")}
    return marked or (set(spec) if action.get("sensitive") else set())


def shown_params(action, params):
    """The params as a person may see them: secret values replaced."""
    hidden = secret_params(action)
    return {k: (SECRET_SHOWN if k in hidden else v) for k, v in params.items()}


def render_plan(agent, name, action, params, k=1, n=1):
    """The title and question a person reads, written from the catalogue and the validated params only.
    Secret params are shown as SECRET_SHOWN, never their values."""
    params = shown_params(action, params)
    what = TEMPLATE_RE.sub(lambda m: _plain(params.get(m.group(1), "")), action.get("describe") or "Run " + name)
    suffix = " [%d/%d]" % (k, n) if n > 1 else ""
    title = "Gateway: %s" % what
    if len(title) + len(suffix) > TITLE_MAX:
        title = title[:TITLE_MAX - 3 - len(suffix)] + "..."
    title += suffix
    lines = ["Agent %s asks the gateway to run the write action %s." % (agent, name),
             "What it does: %s" % what]
    if action.get("effect"):
        lines.append("Effect: %s" % action["effect"])
    lines.append("Exact parameters (only these will be sent; text is JSON-escaped):")
    lines += ["  %s = %s" % (key, json.dumps(params[key] if isinstance(params[key], list) else str(params[key])))
              for key in sorted(params)] or ["  (none)"]
    if n > 1:
        lines.append("This request needs %d approvals from different people; this is approval %d of %d." % (n, k, n))
    lines.append("Approving allows this one call, once. Choose %s if anything above is not what you want." % DENY_OPTION)
    return title, "\n".join(lines)


def validate_params(action, given, validators=None):
    validators = BUILTIN_VALIDATORS if validators is None else validators
    spec = action.get("params", {})
    if not isinstance(given, dict):
        raise Refuse(400, "params must be a JSON object")
    out = {}
    for key, val in given.items():
        if key not in spec:
            raise Refuse(400, "param %r is not allowed for this action" % key)
        s = spec[key]
        if s.get("type") == "list":
            try:
                out[key] = gw_exec.check_list(key, val, s)
            except gw_exec.ExecPolicyError as exc:
                raise Refuse(400, str(exc))
            continue
        if isinstance(val, bool) or not isinstance(val, (str, int, float)):
            raise Refuse(400, "param %r must be a string or number" % key)
        if not re.fullmatch(s["pattern"], str(val)):
            raise Refuse(400, "param %r does not match its pattern" % key)
        val = str(val)
        for vname, policy in (s.get("validate") or {}).items():
            try:
                val = validators[vname](val, policy)
            except ValueError as exc:
                raise Refuse(400, "param %r: %s" % (key, exc))
        if s.get("redact"):
            val = gw_filters.redact_text(val)  # e.g. a note body the gateway will post: masked before it is sent
        out[key] = val
    for key, s in spec.items():
        if key not in out and not s.get("optional"):
            raise Refuse(400, "param %r is required" % key)
    for vname, policy in (action.get("validate") or {}).items():
        try:
            out = ACTION_VALIDATORS[vname](out, policy)
        except ValueError as exc:
            raise Refuse(400, str(exc))
    return out


def render_template(tpl, params):
    """A JSON body template: a string that is exactly "{p}" becomes the param value (a key whose optional param is
    absent is dropped); "{p}" inside longer text is replaced as text."""
    if isinstance(tpl, str):
        whole = TEMPLATE_RE.fullmatch(tpl)
        if whole:
            return params.get(whole.group(1))
        return TEMPLATE_RE.sub(lambda m: str(params.get(m.group(1), "")), tpl)
    if isinstance(tpl, dict):
        out = {}
        for k, v in tpl.items():
            r = render_template(v, params)
            if not (r is None and isinstance(v, str) and TEMPLATE_RE.fullmatch(v)):
                out[k] = r
        return out
    if isinstance(tpl, list):
        return [render_template(v, params) for v in tpl]
    return tpl


def load_audit_module():
    """lib/audit.py: DETERMINITY_LIB, /usr/local/lib/determinity (installed), or ../../lib (a checkout)."""
    here = os.path.dirname(os.path.realpath(__file__))
    for d in (ENV("DETERMINITY_LIB"), "/usr/local/lib/determinity", os.path.join(here, "..", "..", "lib")):
        p = os.path.join(d, "audit.py") if d else ""
        if p and os.path.isfile(p):
            spec = importlib.util.spec_from_file_location("determinity_audit", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise RuntimeError("GATEWAY_AUDIT is set but lib/audit.py was not found (set DETERMINITY_LIB)")


def answerer_of(item):
    """Who answered the queue item, if Trinity says: responded_by_id, else responded_by_email, else None."""
    for k in ("responded_by_id", "responded_by_email", "responded_by"):
        v = item.get(k) if isinstance(item, dict) else None
        if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip():
            return str(v).strip()
    return None


def expired(value, now=None):
    """True if an RFC 3339 expires_at lies in the past; an unparseable value counts as expired (fail closed)."""
    if value in (None, ""):
        return False
    try:
        t = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return True
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return t.timestamp() <= (time.time() if now is None else now)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None  # a 3xx comes back to the agent as-is; the credential never follows it


class Gateway:
    def __init__(self, cfg):
        self.cfg = cfg
        cfg.setdefault("plans", os.path.join(os.path.dirname(cfg["ledger"]), "plans.json"))
        cfg.setdefault("plan_ttl", 86400)
        cfg.setdefault("plan_max_per_hour", 20)
        cfg.setdefault("identity", "token")
        cfg.setdefault("self_principals", [])
        cfg.setdefault("require_answerer", True)
        cfg.setdefault("strict_creds", False)
        if cfg["identity"] not in IDENTITY_MODES:
            raise ValueError("identity must be one of %s" % ", ".join(IDENTITY_MODES))
        self.self_principals = {str(p).strip().lower() for p in cfg["self_principals"] if str(p).strip()}
        self.validators = load_validators(cfg.get("validators_dir"))
        self.tokens = load_tokens(cfg["tokens"]) if cfg["identity"] != "source_ip" or os.path.exists(cfg["tokens"]) else {}
        self.actions = load_actions(cfg["actions"], self.validators)
        self.acl, self.profiles = load_acl(cfg["acl"])
        self.ip_agents = {}
        for agent, prof in self.profiles.items():
            for ip in prof["sources"]:
                if self.ip_agents.setdefault(ip, agent) != agent:
                    raise ValueError("acl: source address %s is listed for two agents" % ip)
        self.rate = RateWindow()
        self.ledger_lock = threading.Lock()
        self.plan_lock = threading.Lock()
        self.opener = urllib.request.build_opener(NoRedirect)
        self.audit = None
        if cfg.get("audit"):  # fail at start, not at the first call, if the audit log cannot be used
            self.audit = load_audit_module().AuditWriter(cfg["audit"], "gateway")

    def profile(self, agent):
        return self.profiles.get(agent) or {"clearance": set(DEFAULT_CLEARANCE), "sources": [], "trinity_principals": set(),
                                            "rate": {}, "action_rate": {}}

    # -- Trinity and upstream; tests replace these three --
    def _trinity_token(self):
        with open(self.cfg["trinity_token_file"], encoding="utf-8") as fh:
            return fh.read().strip()

    def trinity_get(self, item_id):
        """GET /api/operator-queue/{item_id}: routers/operator_queue.py (get_queue_item) in the Trinity source.
        A person's user-scoped key reads the whole row, including responded_by_id; machine keys do not."""
        req = urllib.request.Request("%s/api/operator-queue/%s" % (self.cfg["trinity_url"], urllib.parse.quote(str(item_id), safe="")),
                                     headers={"Authorization": "Bearer " + self._trinity_token()})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read(MAX_RESPONSE))

    def trinity_raise(self, agent, ask):
        """POST /api/agents/{agent}/operator-queue (raise_my_ask). The token is an admin's user-scoped key; the
        X-Trinity-Act-As-Agent header makes the ask the calling agent's own. Returns the receipt."""
        req = urllib.request.Request(
            "%s/api/agents/%s/operator-queue" % (self.cfg["trinity_url"], urllib.parse.quote(agent, safe="")),
            data=json.dumps(ask).encode(), method="POST",
            headers={"Authorization": "Bearer " + self._trinity_token(), "Content-Type": "application/json",
                     "X-Trinity-Act-As-Agent": agent})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read(MAX_RESPONSE))

    def send(self, method, url, headers, body):
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            resp = self.opener.open(req, timeout=self.cfg["timeout"])
        except urllib.error.HTTPError as e:  # non-2xx is a normal answer, pass it on
            resp = e
        except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
            raise Unavailable(504, "upstream unreachable (%s)" % type(getattr(e, "reason", e)).__name__)
        data = resp.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise Refuse(502, "upstream response larger than %d bytes" % MAX_RESPONSE)
        return resp.status if hasattr(resp, "status") else resp.code, resp.headers.get("Content-Type", "application/octet-stream"), data

    # -- credentials (files only the gateway can read) --
    def cred_path(self, ref):
        path = os.path.join(self.cfg["creds"], ref)
        try:
            st = os.stat(path)
        except OSError:
            raise Refuse(503, "credential %r not available" % ref)
        if self.cfg["strict_creds"] and st.st_mode & 0o077:
            raise Refuse(503, "credential %r is readable by others; it must be mode 0600 or stricter" % ref)
        return path

    def read_cred(self, ref):
        path = self.cred_path(ref)
        try:
            with open(path, encoding="utf-8") as fh:
                value = fh.read().strip()
        except OSError:
            raise Refuse(503, "credential %r not available" % ref)
        if not value:
            raise Refuse(503, "credential %r is empty" % ref)
        return value

    @staticmethod
    def cred_ref(cred, params):
        """The credential file for this call: credential.by_param picks one by a validated param value (a fixed map in
        the gateway's config, e.g. one token per project), else credential.ref."""
        bp = cred.get("by_param")
        if bp:
            ref = bp["refs"].get(str(params.get(bp["param"], "")))
            if ref:
                return ref
            if cred.get("ref"):
                return cred["ref"]
            raise Refuse(403, "no credential is configured for %s=%r" % (bp["param"], str(params.get(bp["param"]))[:64]))
        return cred["ref"]

    def cred_refs(self, action):
        refs = set()
        cred = action.get("credential")
        if cred:
            if cred.get("ref"):
                refs.add(cred["ref"])
            refs.update((cred.get("by_param") or {}).get("refs", {}).values())
        for el in list(action.get("argv", [])) + list((action.get("env") or {}).values()):
            refs.update(gw_exec.CRED_RE.findall(el))
            refs.update(gw_exec.CREDVAL_RE.findall(el))
        return refs

    def literals(self, action):
        vals = []
        for ref in self.cred_refs(action):
            try:
                vals.append(self.read_cred(ref))
            except Refuse:
                pass
        return gw_filters.literals_from(vals)

    # -- state files (plans the gateway raised; ids already spent) --
    def _read_json(self, path, what):
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            raise Refuse(503, "%s unavailable; writes fail closed" % what)
        if not isinstance(data, dict):
            raise Refuse(503, "%s unavailable; writes fail closed" % what)
        return data

    def _write_json(self, path, obj, what):
        tmp = path + ".tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(obj, fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except (OSError, ValueError):
            raise Refuse(503, "%s unavailable; writes fail closed" % what)

    def new_plan_id(self):
        return "gwp-" + secrets.token_hex(16)

    def once_key(self, name, action, params):
        tpl = action.get("once_per")
        if not tpl:
            return None
        return "once:%s:%s" % (name, TEMPLATE_RE.sub(lambda m: str(params.get(m.group(1), "")), tpl))

    # -- plan: the gateway raises the ask(s), in its own words --
    def make_plan(self, agent, name, action, params):
        if not self.rate.take((agent, "plan"), self.cfg["plan_max_per_hour"]):
            raise Refuse(429, "too many plans this hour")
        n = int(action.get("approvals_required", 1))
        digest = plan_hash(name, params)
        plan_id = self.new_plan_id()
        if canon_id(plan_id) is None:
            raise Refuse(503, "cannot make a plan id")
        items = []
        for k in range(1, n + 1):
            title, question = render_plan(agent, name, action, params, k, n)
            if len(question) > QUESTION_MAX:
                raise Refuse(413, "the rendered request is too long for a person to read in full; shorten the params")
            rid = plan_id if k == 1 else "%s.%d" % (plan_id, k)
            ask = {"request_id": rid, "type": "approval", "title": title, "question": question,
                   "options": [APPROVE_OPTION, DENY_OPTION],
                   "context": {"gateway": {"plan_id": plan_id, "agent": agent, "action": name,
                                           "params": shown_params(action, params), "approval": "%d of %d" % (k, n),
                                           "data_class": action.get("data_class", DEFAULT_DATA_CLASS)}}}
            try:
                receipt = self.trinity_raise(agent, ask)
            except Exception as exc:
                raise Unavailable(503, "cannot raise the approval request (%s); writes fail closed" % type(exc).__name__)
            item_id = receipt.get("id") if isinstance(receipt, dict) else None
            if not isinstance(receipt, dict) or receipt.get("status") != "created" or receipt.get("request_id") != rid \
                    or isinstance(item_id, bool) or not isinstance(item_id, (str, int)) or canon_id(item_id) is None:
                raise Refuse(503, "unexpected answer when raising the approval request; writes fail closed")
            items.append({"item_id": str(item_id), "request_id": rid, "title": title, "question": question})
        now = int(time.time())
        with self.plan_lock:
            plans = self._read_json(self.cfg["plans"], "plans file")
            plans = {k: v for k, v in plans.items() if isinstance(v, dict) and now - int(v.get("at", 0)) < self.cfg["plan_ttl"]}
            rec = {"agent": agent, "action": name, "hash": digest, "item_id": items[0]["item_id"],
                   "title": items[0]["title"], "question": items[0]["question"], "at": now}
            if n > 1:
                rec["items"] = items
            plans[canon_id(plan_id)] = rec
            self._write_json(self.cfg["plans"], plans, "plans file")
        return plan_id, items

    def load_plan(self, agent, name, params, plan_id):
        """The plan record this gateway wrote, if it is this agent's, for this action and these params."""
        cid = canon_id(plan_id)
        if cid is None:
            raise Refuse(403, "write actions need a plan_id from POST /plan/<action>")
        with self.plan_lock:
            plans = self._read_json(self.cfg["plans"], "plans file")
        rec = plans.get(cid)
        if not isinstance(rec, dict) or rec.get("agent") != agent:
            raise Refuse(403, "unknown plan")
        if rec.get("action") != name or rec.get("hash") != plan_hash(name, params):
            raise Refuse(403, "the plan was made for a different action or different params")
        if int(time.time()) - int(rec.get("at", 0)) >= self.cfg["plan_ttl"]:
            raise Refuse(403, "plan expired; make a new one")
        return cid, rec

    @staticmethod
    def plan_items(cid, rec):
        if isinstance(rec.get("items"), list) and rec["items"]:
            return rec["items"]
        return [{"item_id": rec.get("item_id"), "request_id": cid, "title": rec.get("title", ""),
                 "question": rec.get("question", "")}]

    # -- approval --
    def answerer_refusal(self, agent, answerer):
        """Why this answerer cannot approve, or None."""
        if answerer is None:
            return "Trinity did not say who answered; the gateway needs a person's identity on the answer"
        a = answerer.strip().lower()
        if a in self.self_principals:
            return "the answer came from the gateway's own Trinity account; a person must answer"
        if a == agent.lower() or a in self.profile(agent)["trinity_principals"]:
            return "the answer came from the requesting agent's own identity"
        return None

    def check_approval(self, agent, name, params, plan_id):
        cid, rec = self.load_plan(agent, name, params, plan_id)
        items = self.plan_items(cid, rec)
        if any(self.is_used(cid, it.get("item_id")) for it in items):
            raise Refuse(403, "approval already used")
        action = self.actions[name]
        need = max(int(action.get("approvals_required", 1)), len(items))
        answerers = []
        for it in items:
            try:
                item = self.trinity_get(it["item_id"])
            except Exception as exc:  # unreachable, 4xx, bad JSON: all the same answer
                raise Unavailable(503, "cannot verify approval (%s); writes fail closed" % type(exc).__name__)
            if not isinstance(item, dict) or item.get("agent_name") != agent:
                raise Refuse(403, "approval does not belong to this agent")
            if canon_id(item.get("id")) != canon_id(it["item_id"]) or canon_id(item.get("request_id")) != canon_id(it["request_id"]):
                raise Refuse(403, "approval is not the request this gateway raised for this plan")
            if item.get("type", "approval") != "approval":
                raise Refuse(403, "the queue item is not an approval")
            if str(item.get("title") or "").strip() != it["title"].strip() or str(item.get("question") or "").strip() != it["question"].strip():
                raise Refuse(403, "approval text differs from what this gateway wrote")
            if "options" in item and item["options"] != [APPROVE_OPTION, DENY_OPTION]:
                raise Refuse(403, "approval options differ from what this gateway wrote")
            if str(item.get("status", "")).lower() not in ("responded", "acknowledged") or \
                    str(item.get("response", "")).strip() != APPROVE_OPTION:
                raise Refuse(403, "approval is not approved")
            if expired(item.get("expires_at")):
                raise Refuse(403, "the approval request expired")
            who = answerer_of(item)
            if self.cfg["require_answerer"] or who is not None:
                why = self.answerer_refusal(agent, who)
                if why:
                    raise Refuse(403, why)
            answerers.append((who or "").strip().lower())
        if len(items) < need:
            raise Refuse(403, "this action needs %d approvals" % need)
        if len(items) > 1 and (not all(answerers) or len(set(answerers)) != len(answerers)):
            raise Refuse(403, "this action needs approvals from %d different people" % need)
        return cid, dict(rec, answerer=",".join(a for a in answerers if a) or None, items=items,
                         item_id=",".join(str(i["item_id"]) for i in items))

    def burn(self, cid, items, agent, name, once=None):
        """Record the plan, its queue item(s) and its once_per key as used; refuse if any was used or the ledger
        cannot be written. items: a list of plan items or one item id (older callers)."""
        ids = [i["item_id"] for i in items] if isinstance(items, list) else [items]
        with self.ledger_lock:
            used = self.read_ledger()
            keys = [cid] + ["item:" + (canon_id(i) or "") for i in ids] + ([once] if once else [])
            if any(k in used for k in keys):
                raise Refuse(403, "approval already used" if not (once and once in used) else "already done once for %s" % once[5:])
            for k in keys:
                used[k] = {"agent": agent, "action": name, "at": int(time.time())}
            self._write_json(self.cfg["ledger"], used, "used-approval ledger")

    def read_ledger(self):
        return self._read_json(self.cfg["ledger"], "used-approval ledger")

    def is_used(self, cid, item_id=None):
        used = self.read_ledger()
        return cid in used or ("item:" + (canon_id(item_id) or "")) in used

    def used(self, plan_id):
        return self.is_used(canon_id(plan_id) or "")

    # -- precheck: a read and predicates, at plan time and right before the write --
    def run_read(self, name, params):
        """Run a read action as the gateway (no agent involved). Returns (status, parsed JSON or None)."""
        action = self.actions[name]
        if action.get("type", "http") == "exec":
            status, _, data = self.run_exec(action, params)
            body = json.loads(data)
            return status, body.get("json")
        url, headers, payload = self.build(action, params)
        status, ctype, data = self.send(action["method"], url, headers, payload)
        data, ctype = self.filter(action, data, ctype)
        try:
            return status, json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return status, None

    def precheck(self, action, params):
        pcs = action.get("precheck")
        if not pcs:
            return None
        for pc in (pcs if isinstance(pcs, list) else [pcs]):  # every read must pass, in order
            ref = self.actions[pc["action"]]
            rp = {k: TEMPLATE_RE.sub(lambda m: str(params.get(m.group(1), "")), str(v)) for k, v in (pc.get("params") or {}).items()}
            rp = validate_params(ref, rp, self.validators)
            status, obj = self.run_read(pc["action"], rp)
            if not 200 <= int(status) < 300 or obj is None:
                raise Refuse(409, "precheck: %s answered status %s without JSON; nothing was done" % (pc["action"], status))
            why = gw_predicates.first_failure(pc["predicates"], obj, params)
            if why:
                raise Refuse(409, "precheck failed (%s: %s); nothing was done" % (pc["action"], why))
        return "pass"

    # -- rate limits --
    def check_rate(self, agent, name, action):
        limit = action.get("max_per_hour")
        if limit and not self.rate.take((agent, name), int(limit)):
            raise Refuse(429, "hourly cap for this action reached")
        prof = self.profile(agent)
        for scope, key, rates in (("agent", ("agent", agent), prof["rate"]),
                                  ("agent and action", ("agent-action", agent, name), prof["action_rate"].get(name) or {})):
            for field, window in (("per_minute", 60), ("per_hour", 3600)):
                if rates.get(field) and not self.rate.take(key, int(rates[field]), window):
                    raise Refuse(429, "rate limit for this %s reached (%s %d)" % (scope, field.replace("_", " "), int(rates[field])))

    # -- audit --
    def audit_event(self, info, decision=None, upstream_status=None):
        """Append one event to the audit log. Raises on failure; callers decide whether that refuses the call."""
        if self.audit is None:
            return
        agent = info["agent"] if info["agent"] != "-" else None
        self.audit.write(actor=("agent:" + agent) if agent else "unauthenticated", agent=agent, action=info["action"][:64],
                         decision=decision or info["decision"], params_hash=info.get("params_sha256"),
                         ask_id=info.get("ask_id"), answerer=info.get("answerer"), upstream_status=upstream_status)

    # -- the one entry point --
    def process(self, route, token, name, raw_body, source_ip=None):
        """Return (status, content_type, bytes, log_info). log_info: dict(agent, action, decision, detail).
        With an audit log configured, one event per call is appended (best effort: a failure is logged, the
        answer stands; the write path's fail-closed event is written inside _process)."""
        status, ctype, data, info = self._process(route, token, name, raw_body, source_ip)
        if self.audit is not None:
            try:
                self.audit_event(info, upstream_status=info.get("upstream_status"))
            except Exception as exc:
                print("audit: cannot write the event for %s/%s (%s)" % (info["agent"], info["action"][:64], type(exc).__name__), flush=True)
        return status, ctype, data, info

    def identify(self, token, source_ip):
        mode = self.cfg["identity"]
        if mode == "source_ip":
            agent = self.ip_agents.get(source_ip or "")
            if not agent:
                raise Refuse(401, "unknown source address")
            return agent
        agent = lookup_agent(self.tokens, token)
        if not agent:
            raise Refuse(401, "unknown token")
        if mode == "token+source_ip" and (source_ip or "") not in self.profile(agent)["sources"]:
            raise Refuse(401, "token used from an address not registered for this agent")
        return agent

    def _process(self, route, token, name, raw_body, source_ip=None):
        info = {"agent": "-", "action": name, "decision": "refuse", "detail": ""}
        try:
            agent = self.identify(token, source_ip)
            info["agent"] = agent
            action = self.actions.get(name)
            if action is None or name not in self.acl.get(agent, []):
                raise Refuse(403, "agent %s may not call action %r" % (agent, name))  # same text for unknown and denied
            dc = action.get("data_class", DEFAULT_DATA_CLASS)
            if dc not in self.profile(agent)["clearance"]:
                raise Refuse(403, "agent %s is not cleared for %s data (action %s)" % (agent, dc, name))
            if not action.get("enabled", True):
                raise Refuse(403, "action %s is switched off in the gateway's config" % name)
            is_write = action["kind"] == "write"
            if len(raw_body) > MAX_REQUEST:
                raise Refuse(413, "request too large")
            try:
                body = json.loads(raw_body or b"{}")
            except ValueError:
                raise Refuse(400, "body must be JSON")
            if not isinstance(body, dict):
                raise Refuse(400, "body must be a JSON object")
            plan_id = body.get("plan_id")
            params = validate_params(action, body["params"] if "params" in body else
                                     {k: v for k, v in body.items() if k not in ("plan_id", "approval_id")}, self.validators)
            info["params_sha256"] = plan_hash(name, params)
            shown = "[sensitive]" if action.get("sensitive") else json.dumps(shown_params(action, params))[:300]
            info["detail"] = "params=%s" % shown
            once = self.once_key(name, action, params) if is_write else None
            if route == "plan":
                info["decision"] = "plan"
                out = {"action": name, "kind": action["kind"], "needs_approval": is_write, "plan_sha256": plan_hash(name, params),
                       "data_class": dc}
                if is_write:
                    if os.path.exists(self.cfg["disable"]):
                        raise Refuse(503, "writes are switched off (kill switch)")
                    if once and once in self.read_ledger():
                        raise Refuse(409, "already done once for %s" % once[5:])
                    if int(action.get("approvals_required", 1)) == 0:
                        out["needs_approval"] = False
                        if not self.cfg["dry_run"]:
                            out["precheck"] = self.precheck(action, params)
                        out["hint"] = "a bounded write: no approval is raised; call POST /act/%s" % name
                    elif self.cfg["dry_run"]:
                        out["dry_run"] = True  # nothing is raised or read in dry-run
                    else:
                        out["precheck"] = self.precheck(action, params)
                        pid, items = self.make_plan(agent, name, action, params)
                        info["ask_id"] = ",".join(i["item_id"] for i in items)
                        out.update({"plan_id": pid, "queue_item_id": items[0]["item_id"],
                                    "queue_item_ids": [i["item_id"] for i in items], "approvals_required": len(items),
                                    "title": items[0]["title"], "question": items[0]["question"],
                                    "hint": "a person must approve the queue item(s); then call POST /act/%s with this plan_id" % name})
                return 200, "application/json", json.dumps(out).encode(), info
            if is_write and os.path.exists(self.cfg["disable"]):
                raise Refuse(503, "writes are switched off (kill switch)")
            if is_write:
                if int(action.get("approvals_required", 1)) == 0:
                    # a bounded write (once_per, precheck and max_per_hour are mandatory): no person in the loop,
                    # but the kill switch, the precheck, the ledger and the audit record still apply
                    cid, rec = "gwa-" + secrets.token_hex(16), {"items": [], "item_id": None}
                else:
                    if plan_id is None and body.get("approval_id") is not None:
                        raise Refuse(403, "approval_id is no longer accepted: call POST /plan/<action> and use its plan_id")
                    cid, rec = self.check_approval(agent, name, params, plan_id)
                    info["ask_id"], info["answerer"] = rec["item_id"], rec.get("answerer")
                if once and once in self.read_ledger():
                    raise Refuse(409, "already done once for %s" % once[5:])
            self.check_rate(agent, name, action)
            if self.cfg["dry_run"]:
                info["decision"] = "dry-run"
                if action.get("type", "http") == "exec":
                    try:
                        argv = gw_exec.build_argv(action, params, lambda ref: "[cred:%s]" % ref)
                    except gw_exec.ExecPolicyError as exc:
                        raise Refuse(400, str(exc))
                    out = {"dry_run": True, "would_run": "[sensitive]" if action.get("sensitive") or secret_params(action) else argv}
                else:
                    url, headers, payload = self.build(action, params)
                    out = {"dry_run": True, "would_call": "%s %s" % (action["method"], "[sensitive]" if action.get("sensitive") or secret_params(action) else url),
                           "headers": sorted(headers), "body_bytes": len(payload or b"")}
                return 200, "application/json", json.dumps(out).encode(), info
            if action.get("type", "http") == "http":
                url, headers, payload = self.build(action, params)  # fails closed on a missing credential, before anything is spent
            if is_write:
                self.precheck(action, params)  # the live state, right before acting
                if self.audit is not None:  # the record of an approved write exists before the write happens
                    try:
                        self.audit_event(info, decision="approved")
                    except Exception as exc:
                        raise Refuse(503, "audit log unavailable (%s); writes fail closed" % type(exc).__name__)
                self.burn(cid, rec["items"], agent, name, once)  # before sending: single use even if upstream fails
            info["decision"] = "allow"
            if action.get("type", "http") == "exec":
                status, ctype, data = self.run_exec(action, params)
            else:
                status, ctype, data = self.send(action["method"], url, headers, payload)
                info["upstream_status"] = status
                try:
                    data, ctype = self.filter(action, data, ctype)
                except gw_filters.FilterError as exc:
                    raise Refuse(502, str(exc))
            info["upstream_status"] = status
            return status, ctype, data, info
        except Refuse as r:
            info["decision"] = "refuse"
            return r.status, "application/json", json.dumps({"error": r.error, "reason": r.reason}).encode(), info
        except Exception as exc:  # fail closed, never leak internals
            info["decision"] = "error"
            return 502, "application/json", json.dumps({"error": "gateway error", "type": type(exc).__name__}).encode(), info

    def filter(self, action, data, ctype):
        return gw_filters.filter_body(data, ctype, action.get("response"), self.literals(action))

    def run_exec(self, action, params):
        """Run an exec action. Returns (status, content_type, body bytes): 200 when the command exits 0, else 502."""
        try:
            argv = gw_exec.build_argv(action, params, self.cred_path)
            env = gw_exec.build_env(action, self.cred_path, self.read_cred)
        except gw_exec.ExecPolicyError as exc:
            raise Refuse(400, str(exc))
        try:
            code, so, se, truncated = gw_exec.run(argv, env, int(action.get("timeout", 30)),
                                                   int(action.get("max_output", MAX_RESPONSE)))
        except subprocess.TimeoutExpired:
            raise Unavailable(504, "the command timed out")
        except OSError as exc:
            raise Unavailable(503, "cannot start the command (%s)" % type(exc).__name__)
        lits, spec = self.literals(action), action.get("response") or {}
        err = se.decode("utf-8", "replace")
        if "kubectl" in (action.get("validate") or {}):
            # kubectl's stderr can carry a whole object: a projection that fails at run time prints the object it
            # was given (annotations, last-applied-configuration, env) in Go syntax, which neither drop_fields nor
            # text redaction can filter. A failed kubectl call returns a fixed error; the host log keeps only the exit
            # code and the stderr size.
            if code != 0:
                print("exec: kubectl exited %d; %d bytes of stderr withheld from the reply" % (code, len(se)), flush=True)
                err = None
            else:
                err = gw_kubectl.cut_template_dump(err)
        out = {"exit_code": code, "truncated": truncated,
               "stderr": gw_kubectl.FAILED_STDERR if err is None else gw_filters.filter_text(err[:8192], spec, lits)}
        text = so.decode("utf-8", "replace")
        parsed = None
        if text.lstrip()[:1] in ("{", "["):
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
        if parsed is not None:
            out["json"] = gw_filters.filter_json(parsed, spec, lits)
        else:
            out["stdout"] = gw_filters.filter_text(text, spec, lits)
        data = json.dumps(out).encode()
        cap = spec.get("max_bytes")
        if cap and len(data) > cap + 4096:
            raise Refuse(502, "command output is over this action's cap of %d bytes; narrow the request" % cap)
        return (200 if code == 0 else 502), "application/json", data

    def build(self, action, params):
        quoted = {k: urllib.parse.quote(v, safe="") for k, v in params.items() if isinstance(v, str)}
        url = TEMPLATE_RE.sub(lambda m: quoted.get(m.group(1), ""), action["url"])
        headers = {"Accept": "application/json", "User-Agent": "determinity-gateway"}
        headers.update(action.get("headers") or {})
        cred = action.get("credential")
        if cred:
            value = self.read_cred(self.cred_ref(cred, params))
            headers[cred.get("header", "Authorization")] = cred.get("prefix", "Bearer ") + value
        payload = None
        if "body" in action:
            payload = json.dumps(render_template(action["body"], params)).encode()
            headers["Content-Type"] = "application/json"
        elif action["method"] != "GET":  # params not used in the URL travel as the JSON body
            used = set(TEMPLATE_RE.findall(action["url"]))
            payload = json.dumps({k: v for k, v in params.items() if k not in used}).encode()
            headers["Content-Type"] = "application/json"
        return url, headers, payload


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "gateway"

    def log_message(self, *a):
        pass

    def reply(self, status, ctype, data):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/healthz":
            return self.reply(200, "application/json", b'{"ok": true}')
        self.reply(404, "application/json", b'{"error": "unknown route"}')

    def do_POST(self):
        m = re.fullmatch(r"/(act|plan)/([A-Za-z0-9._-]{1,64})", self.path.split("?")[0])
        if not m:
            return self.reply(404, "application/json", b'{"error": "unknown route"}')
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self.reply(400, "application/json", b'{"error": "refused", "reason": "bad Content-Length"}')
        raw = self.rfile.read(max(0, min(length, MAX_REQUEST + 1)))
        auth = self.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        status, ctype, data, info = self.server.gw.process(m.group(1), token, m.group(2), raw, source_ip=self.client_address[0])
        self.reply(status, ctype, data)
        print("%s agent=%s action=%s decision=%s status=%s %s" % (
            time.strftime("%FT%T"), info["agent"], info["action"][:64], info["decision"], status,
            info["detail"]), flush=True)

    do_PUT = do_PATCH = do_DELETE = lambda self: self.reply(405, "application/json", b'{"error": "use POST /act/<action>"}')


def _flag(name, default):
    return ENV(name, default).strip().lower() in ("1", "true", "yes", "on")


def config(dry_run=False):
    # under systemd LoadCredential the files appear in $CREDENTIALS_DIRECTORY
    creds = ENV("GATEWAY_CREDS") or ENV("CREDENTIALS_DIRECTORY") or "/etc/determinity/gateway/creds"
    audit = ENV("GATEWAY_AUDIT", "/var/lib/determinity/gateway/audit.jsonl")
    return {
        "bind": ENV("GATEWAY_BIND", "127.0.0.1"), "port": int(ENV("GATEWAY_PORT", "8780")),
        "tokens": ENV("GATEWAY_TOKENS", "/etc/determinity/gateway/tokens"),
        "actions": ENV("GATEWAY_ACTIONS", "/etc/determinity/gateway/actions.json"),
        "acl": ENV("GATEWAY_ACL", "/etc/determinity/gateway/acl.json"),
        "creds": creds, "disable": ENV("GATEWAY_DISABLE", "/etc/determinity/gateway.disable"),
        "ledger": ENV("GATEWAY_LEDGER", "/var/lib/determinity/gateway/used.json"),
        "plans": ENV("GATEWAY_PLANS", "/var/lib/determinity/gateway/plans.json"),
        "plan_ttl": int(ENV("GATEWAY_PLAN_TTL", "86400")), "plan_max_per_hour": int(ENV("GATEWAY_PLAN_MAX_PER_HOUR", "20")),
        "trinity_url": ENV("TRINITY_URL", "http://127.0.0.1:8000").rstrip("/"),
        "trinity_token_file": ENV("TRINITY_TOKEN_FILE", "/etc/determinity/gateway/trinity-token"),
        "timeout": int(ENV("GATEWAY_TIMEOUT", "20")), "dry_run": dry_run,
        "audit": "" if audit.strip().lower() in ("", "off", "none") else audit,
        "identity": ENV("GATEWAY_IDENTITY", "token"),
        "self_principals": [p for p in ENV("GATEWAY_SELF_PRINCIPALS", "").split(",") if p.strip()],
        "require_answerer": _flag("GATEWAY_REQUIRE_ANSWERER", "1"),
        "strict_creds": _flag("GATEWAY_STRICT_CREDS", "1"),
        "validators_dir": ENV("GATEWAY_VALIDATORS", ""),
    }


def check_config(cfg, out=print):
    """--check: JSON Schema validation, then the gateway's own load, then credential files and their modes.
    Returns the number of errors (warnings are printed but do not count)."""
    errors = []
    for what in ("actions", "acl"):
        try:
            errors += gw_schema.validate_file(cfg[what], SCHEMAS[what])
        except OSError as exc:
            errors.append("%s: cannot read (%s)" % (cfg[what], exc))
    if errors:
        for e in errors:
            out("error: " + e)
        return len(errors)
    try:
        gw = Gateway(dict(cfg, audit=""))
    except (OSError, ValueError, RuntimeError) as exc:
        out("error: %s" % exc)
        return 1
    for agent, names in gw.acl.items():
        for n in names:
            if n not in gw.actions:
                errors.append("acl for %s names unknown action %s" % (agent, n))
    refs = set()
    for name, a in gw.actions.items():
        refs |= gw.cred_refs(a)
    for ref in sorted(refs):
        path = os.path.join(cfg["creds"], ref)
        try:
            st = os.stat(path)
        except OSError:
            errors.append("credential file %s is missing" % path)
            continue
        if st.st_mode & 0o077:
            errors.append("credential file %s is mode %o; it must be 0600 or stricter (readable by the gateway only)"
                          % (path, stat.S_IMODE(st.st_mode)))
    warnings = []
    if not gw.self_principals:
        warnings.append("GATEWAY_SELF_PRINCIPALS is empty: the gateway cannot refuse an approval answered with its own "
                        "Trinity account; set it to that account's user id and email")
    for name, a in gw.actions.items():
        if a["kind"] == "write" and int(a.get("approvals_required", 1)) == 0:
            warnings.append("action %s is a write with approvals_required 0: it runs without a person's approval "
                            "(bounded by once_per, precheck and max_per_hour)" % name)
    if not cfg["require_answerer"]:
        warnings.append("GATEWAY_REQUIRE_ANSWERER is off: approvals without a recorded answerer are accepted")
    if not cfg.get("audit"):
        warnings.append("GATEWAY_AUDIT is off: requests and decisions are not written to a hash-chained audit log")
    for agent in gw.acl:
        if gw.cfg["identity"] != "token" and not gw.profile(agent)["sources"]:
            warnings.append("identity %s, but agent %s lists no sources" % (gw.cfg["identity"], agent))
        for c in ("business", "tenant"):
            if c in gw.profile(agent)["clearance"]:
                warnings.append("agent %s is cleared for %s data" % (agent, c))
    for w in warnings:
        out("warning: " + w)
    for e in errors:
        out("error: " + e)
    out("tokens: %d, actions: %d (%d exec, %d write), agents in acl: %d, identity: %s, errors: %d" % (
        len(gw.tokens), len(gw.actions), sum(a.get("type") == "exec" for a in gw.actions.values()),
        sum(a["kind"] == "write" for a in gw.actions.values()), len(gw.acl), gw.cfg["identity"], len(errors)))
    return len(errors)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Deterministic egress gateway for agent containers.")
    ap.add_argument("--dry-run", action="store_true", help="decide and log, but never call the upstream (approvals are not burned)")
    ap.add_argument("--check", action="store_true",
                    help="validate actions.json and acl.json against their JSON Schemas, load everything, check credential "
                         "files exist and are mode 0600 or stricter; exit 0 if clean, 1 on errors")
    ap.add_argument("--hash", nargs=2, metavar=("ACTION", "PARAMS_JSON"), help="print the plan sha256 for an action and params, exit")
    args = ap.parse_args(argv)
    if args.hash:
        print(plan_hash(args.hash[0], json.loads(args.hash[1])))
        return 0
    cfg = config(args.dry_run)
    if args.check:
        return 1 if check_config(cfg) else 0
    gw = Gateway(cfg)
    for agent, names in gw.acl.items():
        for n in names:
            if n not in gw.actions:
                print("warning: acl for %s names unknown action %s" % (agent, n), flush=True)
    srv = ThreadingHTTPServer((gw.cfg["bind"], gw.cfg["port"]), Handler)
    srv.gw = gw
    print("gateway listening on %s:%d%s (identity: %s, audit: %s)" % (
        gw.cfg["bind"], gw.cfg["port"], " (dry-run)" if args.dry_run else "", gw.cfg["identity"],
        "on" if gw.audit else "off"), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
