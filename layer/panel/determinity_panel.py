#!/usr/bin/env python3
"""determinity-panel: the data side of Determinity's page in Trinity (Trinity add-on surface, manifest v1).

Trinity draws the page; this service only answers JSON. It reads what the other Determinity pieces already write
(attestation reports, the hash-chained audit logs, the gateway catalogue and ACL, the egress-proxy config, the kill
switch files, the panic state) and turns it into canvas blocks: kpi, table, timeline, markdown, chart. It runs as
a non-root container on a network shared with Trinity's backend only, reads everything read-only, and writes in
one place: its own state directory.

Writes never touch a control directly. A settings change is stored as the desired state plus a request file; a
root systemd path unit on the host (determinity-panel-apply) applies it and records the result. Actions (run an
attestation now, panic, undo a panic) are request files for the same applier. So the container needs no Docker
socket, no root and no write access to /etc/determinity, and every applied change is in the host's audit log.

Every request must carry "Authorization: Bearer <token>" (the token file Trinity's manifest names). Unknown paths
are 404. Standard library only (plus ../../lib/audit.py for the panel's own audit events).

Endpoints:  GET /healthz   GET /panels/{overview,attestation,gateway,egress,agents}
            GET|PUT /settings   POST /actions/{attest-now,panic,panic-undo}
"""
import hmac
import json
import os
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (os.path.join(HERE, "..", "..", "lib"), "/opt/determinity/lib", "/usr/local/lib/determinity", HERE):
    if os.path.exists(os.path.join(_p, "audit.py")):
        sys.path.insert(0, _p)
        break
try:
    import audit as _audit  # noqa: E402
except ImportError:  # the panel still serves read-only data without its own audit log
    _audit = None

ENV = os.environ.get
MAX_BODY = 16 * 1024
TAIL_BYTES = 2 * 1024 * 1024
KILL_PIECES = ("gateway", "egress-proxy", "model-gateway", "ghbroker", "review-signer", "merge-gate")
REQUESTS = ("apply", "attest", "panic", "panic-undo")
SUBTITLE_MAX = 40

# The rootless install profile (determinity-panel-apply --init --rootless) runs without root and without systemd:
# the applier is the user's own crontab entry. What needs root is refused and named, never silently dropped.
ROOTLESS_UNAVAILABLE = {
    "gateway_writes": "Needs root: the gateway kill switch is a root-owned file under /etc/determinity.",
    "egress_mode": "Needs root: the egress-proxy config is root-owned and the proxy is reloaded through systemd.",
    "panic": "Needs root: panic sets root-owned kill switches, blocks agent egress at the host firewall and stops "
             "agents and schedules.",
    "panic-undo": "Needs root: lifting a panic removes root-owned kill switches and the host firewall block.",
}
ATTEST_NO_CMD = ("No attestation command is configured on this host (determinity-panel-apply --init --rootless "
                 "--attest-cmd).")
UNAVAILABLE_LABELS = {"gateway_writes": "Gateway write actions", "egress_mode": "Egress mode", "panic": "Panic",
                      "panic-undo": "Lift panic", "attest-now": "Run attestation now"}
CRON_MINUTE = 7  # rootless attestation runs at minute 7, off the top of the hour


def cron_schedule(minutes):
    """The crontab schedule for "every N minutes", or ValueError when cron cannot run it evenly."""
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 15 <= minutes <= 1440:
        raise ValueError("a whole number of minutes from 15 to 1440")
    if minutes < 60 and 60 % minutes == 0:
        return "%d-59/%d * * * *" % (CRON_MINUTE, minutes)
    if minutes % 60 == 0 and 24 % (minutes // 60) == 0:
        hours = minutes // 60
        return "%d %s * * *" % (CRON_MINUTE, "*" if hours == 1 else "0" if hours == 24 else "*/%d" % hours)
    raise ValueError("cron cannot run every %d minutes evenly in the rootless profile; use 15, 20, 30, 60, 120, "
                     "180, 240, 360, 480, 720 or 1440" % minutes)


def default_config():
    return {
        "etc": ENV("DP_ETC", "/etc/determinity"),
        "state": ENV("DP_STATE", "/state"),
        "attest_dir": ENV("DP_ATTEST_DIR", "/data/attest"),
        "panic_state": ENV("DP_PANIC_STATE", "/addon-state/panic.json"),
        "gateway_actions": ENV("DP_GATEWAY_ACTIONS", "/etc/determinity/gateway/actions.json"),
        "gateway_acl": ENV("DP_GATEWAY_ACL", "/etc/determinity/gateway/acl.json"),
        "gateway_audit": ENV("DP_GATEWAY_AUDIT", "/var-determinity/gateway/audit.jsonl"),
        "egress_config": ENV("DP_EGRESS_CONFIG", "/etc/determinity/egress-proxy/config.json"),
        "egress_audit": ENV("DP_EGRESS_AUDIT", "/var-determinity/egress-proxy/audit.jsonl"),
        "token_file": ENV("DP_TOKEN_FILE", "/run/secrets/panel-token"),
        "profile": ENV("DP_PROFILE", ""),
        "listen": ENV("DP_LISTEN", "0.0.0.0"),
        "port": int(ENV("DP_PORT", "8790")),
    }


# ---- reading ------------------------------------------------------------------------------------------------
def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def tail_jsonl(path, limit=200):
    """The last `limit` JSON objects of a JSON-lines file, newest last. Reads at most TAIL_BYTES from the end."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - TAIL_BYTES))
            chunk = fh.read()
    except OSError:
        return []
    lines = chunk.split(b"\n")
    if size > TAIL_BYTES:
        lines = lines[1:]  # the first line is probably cut
    out = []
    for raw in lines[-limit * 2:]:
        try:
            obj = json.loads(raw)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out[-limit:]


def attest_reports(attest_dir, limit=30):
    """Attestation reports, newest first (attest-<UTC>.json; the name sorts by time)."""
    try:
        names = sorted((n for n in os.listdir(attest_dir) if n.startswith("attest-") and n.endswith(".json")),
                       reverse=True)
    except OSError:
        return []
    out = []
    for n in names[:limit]:
        rep = read_json(os.path.join(attest_dir, n))
        if isinstance(rep, dict) and isinstance(rep.get("probes"), list):
            rep["_file"] = n
            out.append(rep)
    return out


def kill_switches(etc):
    return {p: os.path.exists(os.path.join(etc, p + ".disable")) for p in KILL_PIECES}


def profile(cfg):
    """The install profile. Rootless when DP_PROFILE says so or the applier's profile.json does (either is enough):
    every root-only setting and action is then unavailable, with the reason. profile.json can add items, never
    remove one."""
    p = read_json(os.path.join(cfg["state"], "profile.json"), None)
    p = p if isinstance(p, dict) else {}
    if (cfg.get("profile") or "").strip() != "rootless" and p.get("profile") != "rootless":
        return {"name": "root", "unavailable": {}}
    un = dict(ROOTLESS_UNAVAILABLE)
    extra = p.get("unavailable")
    if isinstance(extra, dict):
        for k, v in extra.items():
            if k not in un:
                un[str(k)] = short(v, 300)
    if not p.get("attest_cmd"):
        un["attest-now"] = ATTEST_NO_CMD
    return {"name": "rootless", "unavailable": un}


def egress_mode(cfg):
    """The egress proxy's mode, or None when no egress-proxy config exists on this host (not installed)."""
    if not os.path.exists(cfg["egress_config"]):
        return None
    c = read_json(cfg["egress_config"], {}) or {}
    return c.get("mode", "enforce") if isinstance(c, dict) else "enforce"


def short(text, n=160):
    text = "" if text is None else str(text)
    return text if len(text) <= n else text[: n - 1] + "\u2026"


def ts_label(ts):
    return (ts or "")[:19].replace("T", " ")


# ---- panels -------------------------------------------------------------------------------------------------
def panel_overview(cfg, now=None):
    reps = attest_reports(cfg["attest_dir"], 1)
    rep = reps[0] if reps else None
    ks = kill_switches(cfg["etc"])
    installed = os.path.isdir(cfg["etc"])
    prof = profile(cfg)
    panic = read_json(cfg["panic_state"], {}) or {}
    panicked = bool(panic.get("active"))
    desired, applied = read_json(os.path.join(cfg["state"], "desired.json"), {}), read_json(os.path.join(cfg["state"], "applied.json"), {})
    pending = bool(desired) and (desired or {}).get("saved_at", "") > (applied or {}).get("applied_at", "")
    tiles = []
    if rep:
        c = rep.get("counts", {})
        tiles.append({"label": "Attestation", "value": str(rep.get("result", "?")).upper(),
                      "status": "good" if rep.get("result") == "pass" else "bad",
                      "hint": "%d pass, %d fail, %d skip" % (c.get("pass", 0), c.get("fail", 0), c.get("skip", 0))})
    else:
        tiles.append({"label": "Attestation", "value": "none yet", "status": "warn", "hint": "no report in the attest directory"})
    if not installed:
        tiles.append({"label": "Gateway writes", "value": "not installed", "status": "warn",
                      "hint": "no control directory (%s) on this host" % cfg["etc"]})
    else:
        tiles.append({"label": "Gateway writes", "value": "OFF" if ks["gateway"] else "on",
                      "status": "warn" if ks["gateway"] else "good", "hint": "kill switch file present" if ks["gateway"] else "kill switch clear"})
    mode = egress_mode(cfg)
    if mode is None:
        tiles.append({"label": "Egress", "value": "not installed", "status": "warn",
                      "hint": "no egress-proxy config on this host"})
    else:
        tiles.append({"label": "Egress", "value": mode, "status": "good" if mode == "enforce" else "warn",
                      "hint": "allowlist enforced" if mode == "enforce" else "logging what it would refuse"})
    if "panic" in prof["unavailable"] and not panicked:
        tiles.append({"label": "Panic", "value": "unavailable", "status": "warn", "hint": "needs root (rootless profile)"})
    else:
        tiles.append({"label": "Panic", "value": "ACTIVE" if panicked else "clear", "status": "bad" if panicked else "good",
                      "hint": ("since " + ts_label(panic.get("at"))) if panicked else "no panic in force"})
    blocks = [{"id": "status", "kind": "kpi", "title": "Controls", "payload": {"tiles": tiles}}]
    if prof["unavailable"]:
        blocks.append({"id": "unavailable", "kind": "table", "title": "Not available in this install (rootless profile)",
                       "payload": {"columns": ["Setting or action", "Why"],
                                   "rows": [[UNAVAILABLE_LABELS.get(k, k), v] for k, v in prof["unavailable"].items()]}})
    rows = [[p, ("SET" if on else "clear") if installed else "not installed"] for p, on in ks.items()]
    blocks.append({"id": "kill", "kind": "table", "title": "Kill switches",
                   "payload": {"columns": ["Component", "Kill switch"], "rows": rows}})
    if pending:
        blocks.append({"id": "pending", "kind": "markdown",
                       "payload": {"markdown": "**Settings saved at %s are waiting for the host to apply them.**" % ts_label(desired.get("saved_at"))}})
    updated = rep.get("generated_at") if rep else None
    summary = ("Last attestation on %s at %s." % (rep.get("host", "?"), ts_label(rep.get("generated_at")))) if rep else \
        "No attestation has run yet; run one from Actions."
    return {"blocks": blocks, "updated_at": updated, "summary": summary}


def panel_attestation(cfg):
    reps = attest_reports(cfg["attest_dir"], 30)
    if not reps:
        return {"blocks": [{"id": "none", "kind": "markdown", "payload": {"markdown":
                "No attestation report found. Schedule `determinity-attest` (see layer/attest) or run one from Actions."}}]}
    rep = reps[0]
    order = {"fail": 0, "skip": 1, "pass": 2}
    probes = sorted(rep["probes"], key=lambda r: (order.get(r.get("status"), 3), r.get("control", ""), r.get("id", "")))
    rows = [[r.get("control", ""), r.get("id", ""), r.get("target", ""), str(r.get("status", "")).upper(), short(r.get("evidence"))]
            for r in probes[:200]]
    hist = list(reversed(reps))
    chart = {"type": "stacked_bar", "labels": [r.get("generated_at") for r in hist],
             "series": [{"label": k, "color": c, "data": [r.get("counts", {}).get(k, 0) for r in hist]}
                        for k, c in (("pass", "#16a34a"), ("fail", "#dc2626"), ("skip", "#9ca3af"))]}
    events = [{"ts": r.get("generated_at"), "label": "%s on %s" % (str(r.get("result", "?")).upper(), r.get("host", "?")),
               "detail": "%(pass)d pass, %(fail)d fail, %(skip)d skip" % {"pass": r.get("counts", {}).get("pass", 0),
                                                                          "fail": r.get("counts", {}).get("fail", 0),
                                                                          "skip": r.get("counts", {}).get("skip", 0)}}
              for r in reps[:20]]
    return {"updated_at": rep.get("generated_at"),
            "summary": "%s: %d probes on %d agent(s); failures first." % (str(rep.get("result")).upper(), len(rep["probes"]), len(rep.get("agents", []))),
            "blocks": [
                {"id": "probes", "kind": "table", "title": "Latest run", "payload": {"columns": ["Control", "Probe", "Target", "Status", "Evidence"], "rows": rows}},
                {"id": "trend", "kind": "chart", "title": "Probe results per run", "payload": chart},
                {"id": "history", "kind": "timeline", "title": "History", "payload": {"events": events}},
            ]}


def panel_gateway(cfg):
    actions = read_json(cfg["gateway_actions"], {}) or {}
    acl = (read_json(cfg["gateway_acl"], {}) or {}).get("agents", {})
    arows = []
    for name, a in sorted(actions.items()):
        if name.startswith("_") or not isinstance(a, dict):
            continue
        writes = a.get("kind") == "write"
        arows.append([name, a.get("kind", ""), a.get("type", "http"), a.get("data_class", ""),
                      ("%d approval(s)" % int(a.get("approvals_required", 1))) if writes else "none", short(a.get("describe"), 100)])
    crow = [[agent, ", ".join(p.get("actions", [])), ", ".join(p.get("clearance", []))]
            for agent, p in sorted(acl.items()) if isinstance(p, dict)]
    events = tail_jsonl(cfg["gateway_audit"], 50)
    drow = [[ts_label(e.get("ts")), e.get("agent") or e.get("actor", ""), e.get("action", ""), e.get("decision", ""),
             "" if e.get("upstream_status") is None else str(e.get("upstream_status"))] for e in reversed(events)]
    counts = {}
    for e in events:
        counts[e.get("decision", "?")] = counts.get(e.get("decision", "?"), 0) + 1
    tiles = [{"label": k, "value": str(v)} for k, v in sorted(counts.items())] or [{"label": "decisions", "value": "0"}]
    return {"updated_at": events[-1].get("ts") if events else None,
            "summary": "%d action(s) in the catalogue, %d agent(s) in the ACL." % (len(arows), len(crow)),
            "blocks": [
                {"id": "decisions-kpi", "kind": "kpi", "title": "Last %d decisions" % len(events), "payload": {"tiles": tiles}},
                {"id": "decisions", "kind": "table", "title": "Recent decisions",
                 "payload": {"columns": ["Time (UTC)", "Agent", "Action", "Decision", "Upstream"], "rows": drow}},
                {"id": "actions", "kind": "table", "title": "Action catalogue",
                 "payload": {"columns": ["Action", "Kind", "Type", "Data class", "Approval", "Description"], "rows": arows}},
                {"id": "acl", "kind": "table", "title": "Agent access",
                 "payload": {"columns": ["Agent", "Actions", "Clearance"], "rows": crow}},
            ]}


def panel_egress(cfg):
    c = read_json(cfg["egress_config"], {}) or {}
    mode = egress_mode(cfg) or "not installed"
    clients = c.get("clients", []) if isinstance(c, dict) else []
    allow = [[cl.get("name", ""), ", ".join(cl.get("sources", [])), ", ".join(cl.get("allow", [])),
              ", ".join(str(p) for p in cl.get("ports", []))] for cl in clients if isinstance(cl, dict)]
    events = [e for e in tail_jsonl(cfg["egress_audit"], 500) if e.get("component", "egress-proxy") == "egress-proxy"]
    would = {}
    refused = 0
    for e in events:
        d = e.get("decision")
        if d == "refuse":
            refused += 1
        if d in ("observe", "refuse"):
            target = (e.get("action") or "").replace("CONNECT ", "")
            key = (e.get("agent") or e.get("actor") or "?", target)
            would[key] = would.get(key, 0) + 1
    wrows = [[who, target, str(n)] for (who, target), n in sorted(would.items(), key=lambda kv: -kv[1])[:100]]
    blocks = [
        {"id": "mode", "kind": "kpi", "title": "Egress proxy", "payload": {"tiles": [
            {"label": "Mode", "value": mode}, {"label": "Clients", "value": str(len(allow))},
            {"label": "Refused (recent)", "value": str(refused)}, {"label": "Would refuse", "value": str(sum(would.values()))}]}},
        {"id": "allow", "kind": "table", "title": "Allowlist", "payload": {"columns": ["Client", "Sources", "Allowed hosts", "Ports"], "rows": allow}},
        {"id": "observe", "kind": "table", "title": "Off-list destinations (observe report)",
         "payload": {"columns": ["Client", "Destination", "Requests"], "rows": wrows}},
    ]
    if mode == "observe":
        blocks.insert(1, {"id": "observe-note", "kind": "markdown", "payload": {"markdown":
                          "Observe mode lets off-list requests through and logs them. Add the destinations you accept to the allowlist, then switch Egress mode to **enforce** in Settings."}})
    return {"blocks": blocks, "updated_at": events[-1].get("ts") if events else None,
            "summary": "%d client(s) in the allowlist; %d recent requests read from the audit log." % (len(allow), len(events))}


def panel_agents(cfg):
    reps = attest_reports(cfg["attest_dir"], 1)
    if not reps:
        return {"blocks": [{"id": "none", "kind": "markdown", "payload": {"markdown": "Agent images are read from the latest attestation report; none yet."}}]}
    rep = reps[0]
    per = {}
    for r in rep["probes"]:
        t = r.get("target")
        if t and t not in ("host", "docker", "*"):
            s = per.setdefault(t, {"pass": 0, "fail": 0, "skip": 0})
            s[r.get("status", "skip")] = s.get(r.get("status", "skip"), 0) + 1
    rows = []
    for a in rep.get("agents", []):
        s = per.get(a.get("name"), {})
        rows.append([a.get("name", ""), a.get("image", ""), a.get("profiles") or "default",
                     "%d / %d / %d" % (s.get("pass", 0), s.get("fail", 0), s.get("skip", 0))])
    return {"updated_at": rep.get("generated_at"), "summary": "%d agent container(s) at the last attestation." % len(rows),
            "blocks": [{"id": "agents", "kind": "table", "title": "Agent containers",
                        "payload": {"columns": ["Agent", "Image", "Profiles", "Pass / fail / skip"], "rows": rows}}]}


PANELS = {"overview": panel_overview, "attestation": panel_attestation, "gateway": panel_gateway,
          "egress": panel_egress, "agents": panel_agents}


# ---- settings -----------------------------------------------------------------------------------------------
SCHEMA = {
    "gateway_writes": {"type": "string", "enum": ["on", "off"]},
    "egress_mode": {"type": "string", "enum": ["enforce", "observe"]},
    "attest_every_minutes": {"type": "integer", "minimum": 15, "maximum": 1440},
    "nav_subtitle": {"type": "string", "maxLength": SUBTITLE_MAX},
}


class Invalid(Exception):
    pass


class Unavailable(Exception):
    """Refused because this install profile cannot do it (HTTP 409, with the reason)."""


def validate(values):
    if not isinstance(values, dict) or not values:
        raise Invalid("values must be a non-empty object")
    out = {}
    for k, v in values.items():
        rule = SCHEMA.get(k)
        if rule is None:
            raise Invalid("%s: not a setting" % k)
        if rule["type"] == "integer":
            if isinstance(v, bool) or not isinstance(v, int) or not rule["minimum"] <= v <= rule["maximum"]:
                raise Invalid("%s: a whole number from %d to %d" % (k, rule["minimum"], rule["maximum"]))
        else:
            if not isinstance(v, str):
                raise Invalid("%s: must be text" % k)
            if "enum" in rule and v not in rule["enum"]:
                raise Invalid("%s: one of %s" % (k, ", ".join(rule["enum"])))
            if "maxLength" in rule:
                v = v.strip()
                if len(v) > rule["maxLength"] or any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
                    raise Invalid("%s: at most %d printable characters" % (k, rule["maxLength"]))
        out[k] = v
    return out


def current_settings(cfg):
    desired = read_json(os.path.join(cfg["state"], "desired.json"), {}) or {}
    applied = read_json(os.path.join(cfg["state"], "applied.json"), {}) or {}
    dv = desired.get("values", {}) if isinstance(desired, dict) else {}
    reps = attest_reports(cfg["attest_dir"], 1)
    values = {
        # live state where the control itself says it; the desired value otherwise
        "gateway_writes": "off" if kill_switches(cfg["etc"])["gateway"] else "on",
        "egress_mode": egress_mode(cfg) or "enforce",  # the schema default; Overview says "not installed"
        "attest_every_minutes": int(dv.get("attest_every_minutes", applied.get("values", {}).get("attest_every_minutes", 60))),
        "nav_subtitle": str(dv.get("nav_subtitle", applied.get("values", {}).get("nav_subtitle", "with Determinity"))),
        "host": reps[0].get("host", "") if reps else "",
    }
    if desired.get("saved_at", "") > applied.get("applied_at", ""):
        note = "Saved %s; the host has not applied it yet." % ts_label(desired.get("saved_at"))
    elif applied.get("applied_at"):
        failed = [k for k, r in (applied.get("results") or {}).items() if not (r or {}).get("ok")]
        note = "Applied by the host at %s%s." % (ts_label(applied.get("applied_at")),
                                                  ("; not applied: " + ", ".join(sorted(failed))) if failed else "")
    else:
        note = "Changes are applied by the host (determinity-panel-apply) within a minute."
    if profile(cfg)["name"] == "rootless":
        note = short("Rootless profile: gateway writes and egress mode are read-only here (they need root). " + note, 300)
    return {"values": values, "note": note}


def write_atomic(path, data):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def now_iso():
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % int((t % 1) * 1000)


def request(cfg, name, actor, extra=None):
    """Drop a request file for the host applier. One pending request per kind; a newer one replaces it."""
    if name not in REQUESTS:
        raise ValueError(name)
    body = {"request": name, "at": now_iso(), "actor": actor}
    body.update(extra or {})
    write_atomic(os.path.join(cfg["state"], "requests", name + ".request"), body)
    return body


class Panel:
    def __init__(self, cfg):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.audit = None
        if _audit is not None:
            try:
                self.audit = _audit.AuditWriter(os.path.join(cfg["state"], "panel-audit.jsonl"), component="panel")
            except Exception:  # an unwritable state dir leaves reads working; writes refuse below
                self.audit = None

    def token(self):
        try:
            with open(self.cfg["token_file"], encoding="utf-8") as fh:
                t = fh.read().strip()
        except OSError:
            return None
        return t or None

    def authorized(self, header):
        want = self.token()
        if not want or not header or not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(header[7:].strip().encode(), want.encode())

    def record(self, actor, action, decision, params=None):
        if self.audit is None:
            raise RuntimeError("the panel audit log is not writable; refusing the change")
        os.makedirs(self.cfg["state"], exist_ok=True)
        self.audit.write(actor="user:" + (actor or "unknown")[:120], agent=None, action=action, decision=decision,
                         params_hash=_audit.params_sha256(params) if params is not None else None)

    def put_settings(self, values, actor):
        clean = validate(values)
        clean.pop("host", None)
        prof = profile(self.cfg)
        for k in sorted(clean):
            if k in prof["unavailable"]:
                raise Unavailable("%s is unavailable in the %s profile: %s" % (k, prof["name"], prof["unavailable"][k]))
        if prof["name"] == "rootless" and "attest_every_minutes" in clean:
            try:
                cron_schedule(clean["attest_every_minutes"])
            except ValueError as exc:
                raise Invalid("attest_every_minutes: %s" % exc)
        with self.lock:
            path = os.path.join(self.cfg["state"], "desired.json")
            desired = read_json(path, {}) or {}
            merged = dict(desired.get("values", {}))
            merged.update(clean)
            self.record(actor, "settings", "requested", clean)
            write_atomic(path, {"values": merged, "saved_at": now_iso(), "saved_by": actor})
            request(self.cfg, "apply", actor, {"keys": sorted(clean)})
        out = current_settings(self.cfg)
        out["values"].update({k: v for k, v in clean.items() if k in ("attest_every_minutes", "nav_subtitle")})
        return out

    def action(self, name, actor):
        mapping = {"attest-now": "attest", "panic": "panic", "panic-undo": "panic-undo"}
        if name not in mapping:
            return None
        prof = profile(self.cfg)
        if name in prof["unavailable"]:
            raise Unavailable("%s is unavailable in the %s profile: %s" % (name, prof["name"], prof["unavailable"][name]))
        with self.lock:
            self.record(actor, "action:" + name, "requested")
            request(self.cfg, mapping[name], actor)
        msg = {"attest-now": "Attestation requested; the report appears here when it finishes (usually under two minutes).",
               "panic": "Panic requested. The host applies it within seconds; Overview shows it once in force.",
               "panic-undo": "Undo requested. Kill switches this panic set are lifted; agents are not restarted."}[name]
        return {"ok": True, "message": msg}


# ---- HTTP ---------------------------------------------------------------------------------------------------
def make_handler(panel):
    class H(BaseHTTPRequestHandler):
        server_version = "determinity-panel"
        sys_version = ""

        def log_message(self, fmt, *args):  # one JSON line per request, no bodies
            sys.stdout.write(json.dumps({"ts": now_iso(), "method": self.command, "path": self.path.split("?")[0],
                                         "status": getattr(self, "_status", 0)}) + "\n")
            sys.stdout.flush()

        def send(self, status, obj):
            self._status = status
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def actor(self):
            return (self.headers.get("X-Trinity-Actor") or "unknown")[:120]

        def gate(self):
            if self.path == "/healthz":
                return True
            if not panel.authorized(self.headers.get("Authorization")):
                self.send(401, {"error": "a valid bearer token is required"})
                return False
            return True

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise Invalid("body too large")
            raw = self.rfile.read(n) if n else b"{}"
            try:
                return json.loads(raw or b"{}")
            except ValueError:
                raise Invalid("body is not JSON")

        def do_GET(self):
            if not self.gate():
                return
            path = self.path.split("?")[0]
            if path == "/healthz":
                return self.send(200, {"ok": True})
            if path.startswith("/panels/") and path[8:] in PANELS:
                try:
                    return self.send(200, PANELS[path[8:]](panel.cfg))
                except Exception as exc:  # a broken input file is a named error, not a dropped connection
                    return self.send(500, {"error": "panel failed: %s" % type(exc).__name__})
            if path == "/settings":
                return self.send(200, current_settings(panel.cfg))
            self.send(404, {"error": "not found"})

        def do_PUT(self):
            if not self.gate():
                return
            if self.path.split("?")[0] != "/settings":
                return self.send(404, {"error": "not found"})
            try:
                b = self.body()
                return self.send(200, panel.put_settings(b.get("values") if isinstance(b, dict) else None, self.actor()))
            except Unavailable as exc:
                return self.send(409, {"error": short(exc, 300)})
            except Invalid as exc:
                return self.send(422, {"error": str(exc)})
            except (OSError, RuntimeError) as exc:
                return self.send(503, {"error": "cannot record the change: %s" % short(exc, 120)})

        def do_POST(self):
            if not self.gate():
                return
            path = self.path.split("?")[0]
            if not path.startswith("/actions/"):
                return self.send(404, {"error": "not found"})
            try:
                self.body()
                out = panel.action(path[9:], self.actor())
            except Unavailable as exc:
                return self.send(409, {"error": short(exc, 300)})
            except Invalid as exc:
                return self.send(422, {"error": str(exc)})
            except (OSError, RuntimeError) as exc:
                return self.send(503, {"error": "cannot record the request: %s" % short(exc, 120)})
            if out is None:
                return self.send(404, {"error": "not found"})
            self.send(200, out)

    return H


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="determinity-panel", description=__doc__.split("\n")[0])
    ap.add_argument("--print-panel", metavar="NAME", help="print one panel as JSON and exit (no server)")
    a = ap.parse_args(argv)
    cfg = default_config()
    if a.print_panel:
        if a.print_panel not in PANELS:
            ap.error("unknown panel; one of: " + ", ".join(PANELS))
        print(json.dumps(PANELS[a.print_panel](cfg), indent=2))
        return 0
    panel = Panel(cfg)
    if not panel.token():
        print("determinity-panel: no token at %s; refusing to start" % cfg["token_file"], file=sys.stderr)
        return 2
    srv = ThreadingHTTPServer((cfg["listen"], cfg["port"]), make_handler(panel))
    print("determinity-panel listening on %s:%d" % (cfg["listen"], cfg["port"]), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
