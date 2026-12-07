#!/usr/bin/env python3
"""determinity-panel: the data side of Determinity's page in Trinity (Trinity add-on framework, manifest v2).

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

Manifest v2 (Trinity's add-on framework) adds, each granted by a Trinity admin:
  health      GET /health: the controls' state, with compliance from the latest attestation.
  events      POST /events: Trinity's audit events, signature-checked, kept in the panel's hash-chained audit log.
  policy hook POST /hooks/agent-start: allow or deny an agent start by its image against the image profiles.
  reports     the latest attestation published onto each attested agent in Trinity (DP_TRINITY_URL).
  platform    panic also asks Trinity for its emergency stop (DP_TRINITY_URL).
  agent panel GET /agent-panels/attestation: one agent's probes (Trinity sends the agent in X-Trinity-Agent).

Endpoints:  GET /healthz   GET /health   GET /panels/{overview,attestation,gateway,egress,agents}
            GET /agent-panels/attestation   GET|PUT /settings   POST /actions/{attest-now,panic,panic-undo}
            POST /events   POST /hooks/agent-start
"""
import calendar
import fnmatch
import hashlib
import hmac
import json
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import deque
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
MAX_EVENT_BODY = 256 * 1024
ADDON_ID = "determinity"
# Trinity's add-on framework derives two keys from the shared token (docs/memory/feature-flows/addon-framework.md):
# one the panel presents when it calls Trinity, one Trinity signs its events with.
INBOUND_LABEL = "trinity-addon-inbound-v1"
EVENTS_LABEL = "trinity-addon-events-v1"
EVENT_SKEW_SECONDS = 300
SEEN_DELIVERIES = 2000
PUBLISH_EVERY_SECONDS = 60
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
NOT_INSTALLED = "not installed"  # shown for a setting whose component is absent on this host; never a value to save
STATUS_ORDER = {"fail": 0, "gap": 1, "skip": 2, "pass": 3}
SCHEDULE_FILE = "schedule.json"  # rootless: the attestation schedule the applier read from the user's crontab
ADOPT_HINT = ("remove that line, or let the panel own it: determinity-panel-apply --init --rootless ... "
              "--adopt-attest-cron")


def cron_minutes(schedule):
    """The interval in minutes of a simple crontab schedule (one run per N minutes or hours, or daily), else None."""
    s = (schedule or "").split()
    if len(s) == 1:
        return {"@hourly": 60, "@daily": 1440, "@midnight": 1440}.get(s[0])
    if len(s) != 5 or s[2:] != ["*", "*", "*"]:
        return None
    m, h = s[0], s[1]
    if m.isdigit() and h.isdigit():
        return 1440
    if m.isdigit() and h == "*":
        return 60
    if m.isdigit() and h.startswith("*/") and h[2:].isdigit() and int(h[2:]) > 0:
        return 60 * int(h[2:])
    if h == "*" and "/" in m:
        rng, step = m.split("/", 1)
        if step.isdigit() and int(step) > 0 and (rng == "*" or (rng.split("-")[0].isdigit() and rng.endswith("-59"))):
            return int(step)
    return None


def count_text(c):
    c = c or {}
    return "%d pass, %d fail, %d gap, %d skip" % (c.get("pass", 0), c.get("fail", 0), c.get("gap", 0), c.get("skip", 0))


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
        # Manifest v2: where Trinity's backend answers the add-on (empty: reports and the emergency stop are off),
        # and the image profiles the agent.start hook checks against.
        "trinity_url": ENV("DP_TRINITY_URL", ""),
        "image_profiles": ENV("DP_IMAGE_PROFILES", "/etc/determinity/agent-image/profiles.json"),
        "image_record": ENV("DP_IMAGE_RECORD", "/etc/determinity/agent-image/build-record.json"),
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


def gateway_installed(cfg):
    """True when the gateway's catalogue or ACL is on this host; its kill switch means nothing without them."""
    return os.path.exists(cfg["gateway_actions"]) or os.path.exists(cfg["gateway_acl"])


def schedule(cfg):
    """The rootless attestation schedule the applier last read from the user's crontab, or None (not read yet)."""
    s = read_json(os.path.join(cfg["state"], SCHEDULE_FILE), None)
    if not isinstance(s, dict):
        return None
    s["managed"] = s.get("managed") if isinstance(s.get("managed"), dict) else None
    s["unmanaged"] = [u for u in s.get("unmanaged") or [] if isinstance(u, dict)]
    return s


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
                      "status": "good" if rep.get("result") == "pass" else "bad", "hint": count_text(c)})
    else:
        tiles.append({"label": "Attestation", "value": "none yet", "status": "warn", "hint": "no report in the attest directory"})
    if not installed or not gateway_installed(cfg):
        tiles.append({"label": "Gateway writes", "value": NOT_INSTALLED, "status": "warn",
                      "hint": ("no control directory (%s) on this host" % cfg["etc"]) if not installed else
                      "no gateway catalogue or ACL on this host"})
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
    order = STATUS_ORDER
    probes = sorted(rep["probes"], key=lambda r: (order.get(r.get("status"), 4), r.get("control", ""), r.get("id", "")))
    rows = [[r.get("control", ""), r.get("id", ""), r.get("target", ""), str(r.get("status", "")).upper(), short(r.get("evidence"))]
            for r in probes[:200]]
    hist = list(reversed(reps))
    chart = {"type": "stacked_bar", "labels": [r.get("generated_at") for r in hist],
             "series": [{"label": k, "color": c, "data": [r.get("counts", {}).get(k, 0) for r in hist]}
                        for k, c in (("pass", "#16a34a"), ("fail", "#dc2626"), ("gap", "#d97706"), ("skip", "#9ca3af"))]}
    events = [{"ts": r.get("generated_at"), "label": "%s on %s" % (str(r.get("result", "?")).upper(), r.get("host", "?")),
               "detail": count_text(r.get("counts"))} for r in reps[:20]]
    blocks = [{"id": "probes", "kind": "table", "title": "Latest run", "payload": {"columns": ["Control", "Probe", "Target", "Status", "Evidence"], "rows": rows}}]
    gaps = [g for g in rep.get("gaps") or [] if isinstance(g, dict)]
    if gaps:
        blocks.append({"id": "gaps", "kind": "table", "title": "Not installed on this host (counts against the result)",
                       "payload": {"columns": ["Component", "Controls", "Why not installed", "Installing it needs", "Needs root"],
                                   "rows": [[str(g.get("component", "")), ", ".join(g.get("controls") or []),
                                             short(g.get("reason"), 300), short(g.get("needs"), 300), str(g.get("root", ""))]
                                            for g in gaps]}})
    blocks += [{"id": "trend", "kind": "chart", "title": "Probe results per run", "payload": chart},
               {"id": "history", "kind": "timeline", "title": "History", "payload": {"events": events}}]
    return {"updated_at": rep.get("generated_at"),
            "summary": "%s: %d probes on %d agent(s) (%s); failures first, then controls not installed here." % (
                str(rep.get("result")).upper(), len(rep["probes"]), len(rep.get("agents", [])), count_text(rep.get("counts"))),
            "blocks": blocks}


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
            s = per.setdefault(t, {"pass": 0, "fail": 0, "gap": 0, "skip": 0})
            s[r.get("status", "skip")] = s.get(r.get("status", "skip"), 0) + 1
    rows = []
    for a in rep.get("agents", []):
        s = per.get(a.get("name"), {})
        rows.append([a.get("name", ""), a.get("image", ""), a.get("profiles") or "default",
                     "%d / %d / %d / %d" % (s.get("pass", 0), s.get("fail", 0), s.get("gap", 0), s.get("skip", 0))])
    return {"updated_at": rep.get("generated_at"), "summary": "%d agent container(s) at the last attestation." % len(rows),
            "blocks": [{"id": "agents", "kind": "table", "title": "Agent containers",
                        "payload": {"columns": ["Agent", "Image", "Profiles", "Pass / fail / gap / skip"], "rows": rows}}]}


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
            if "enum" in rule and v == NOT_INSTALLED:
                raise Invalid("%s: \"not installed\" is shown when the component is absent on this host; it is not "
                              "a value to set" % k)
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
    rootless = profile(cfg)["name"] == "rootless"
    sched = schedule(cfg) if rootless else None
    every = int(dv.get("attest_every_minutes", applied.get("values", {}).get("attest_every_minutes", 60)))
    if sched and sched["managed"] and isinstance(sched["managed"].get("minutes"), int):
        every = sched["managed"]["minutes"]  # what runs, not what was asked for
    elif sched and not sched["managed"]:
        every = next((u["minutes"] for u in sched["unmanaged"] if isinstance(u.get("minutes"), int)), every)
    values = {
        # live state where the control itself says it; "not installed" when the component is absent on this host
        "gateway_writes": NOT_INSTALLED if not (os.path.isdir(cfg["etc"]) and gateway_installed(cfg))
        else "off" if kill_switches(cfg["etc"])["gateway"] else "on",
        "egress_mode": egress_mode(cfg) or NOT_INSTALLED,
        "attest_every_minutes": every,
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
    if rootless:
        note = short(schedule_note(sched) + " Rootless profile: gateway writes and egress mode need root. " + note, 300)
    return {"values": values, "note": note}


def schedule_note(sched):
    """One sentence on when attestation really runs in the rootless profile."""
    if sched is None:
        return "The host has not reported the attestation schedule yet (the applier reads your crontab every minute)."
    if sched.get("error"):
        return short("The host could not read your crontab: %s." % sched["error"], 160)
    m, un = sched["managed"], sched["unmanaged"]
    outside = ", ".join("`%s`" % u.get("schedule", "?") for u in un)
    if m and un:
        return "Attestation runs from your crontab twice: `%s` (this setting) and %s outside the managed block; %s." % (
            m.get("schedule", "?"), outside, ADOPT_HINT)
    if m:
        return "Attestation runs every %s minutes from your crontab (`%s`), set by this setting." % (
            m.get("minutes", "?"), m.get("schedule", "?"))
    if un:
        return "Attestation runs from a crontab line outside the managed block (%s), not this setting; to change it, %s." % (
            outside, ADOPT_HINT)
    return "Attestation is not scheduled: no crontab line runs it. Saving an interval schedules it."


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
        self.seen = deque(maxlen=SEEN_DELIVERIES)  # Trinity event deliveries already recorded (retries, replays)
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

    def record_event(self, envelope, delivery):
        """Keep one of Trinity's events in the panel's hash-chained audit log. False for a duplicate delivery."""
        if self.audit is None:
            raise RuntimeError("the panel audit log is not writable")
        data = envelope.get("data") if isinstance(envelope.get("data"), dict) else {}
        with self.lock:
            if delivery in self.seen:
                return False
            os.makedirs(self.cfg["state"], exist_ok=True)
            actor = "trinity:%s:%s" % (data.get("actor_type") or "?", data.get("actor_id") or "?")
            agent = data.get("target_id") if data.get("target_type") == "agent" else None
            action = "trinity:%s" % envelope.get("type", "?")
            if data.get("event_type") or data.get("event_action"):
                action += ":%s/%s" % (data.get("event_type") or "?", data.get("event_action") or "?")
            self.audit.write(actor=actor[:160], agent=agent, action=action[:200], decision="observed",
                             params_hash=_audit.params_sha256(data))
            self.seen.append(delivery)
        return True

    def agent_start(self, req):
        """Trinity's agent.start policy hook. The decision is kept in the audit log when it can be."""
        subject = req.get("subject") if isinstance(req, dict) else None
        out = decide_agent_start(self.cfg, subject)
        if self.audit is not None:
            try:
                with self.lock:
                    os.makedirs(self.cfg["state"], exist_ok=True)
                    self.audit.write(actor="trinity:policy", agent=(subject or {}).get("agent_name"),
                                     action="hook:agent.start", decision=out["decision"],
                                     params_hash=_audit.params_sha256(subject or {}))
            except Exception:  # noqa: BLE001 — the decision stands; Trinity audits it too
                pass
        return out

    def emergency_stop(self, actor):
        """Panic's Trinity half: ask Trinity to pause schedules and stop agents (scope platform.emergency_stop)."""
        if not self.cfg.get("trinity_url"):
            return None
        status, answer = trinity_post(self.cfg, self.token(), "/api/addon-api/v1/emergency-stop",
                                      {"reason": short("Determinity panic requested by %s" % actor, 300)}, timeout=30)
        ok = 200 <= status < 300
        try:
            self.record(actor, "trinity:emergency-stop", "ok" if ok else "failed:%s" % status)
        except Exception:  # noqa: BLE001 — the panic request itself is already recorded
            pass
        if ok and isinstance(answer, dict):
            return "Trinity paused %s schedule(s) and stopped %s agent(s)." % (answer.get("schedules_paused", 0),
                                                                              answer.get("agents_stopped", 0))
        return "Trinity's emergency stop did not answer (%s); the host still stops agents." % (status or "unreachable")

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
            sched = schedule(self.cfg)
            if sched and sched["unmanaged"]:
                raise Unavailable("attest_every_minutes: attestation already runs from a crontab line outside the "
                                  "managed block (%s); a second schedule would run it twice. To change it, %s." % (
                                      ", ".join(u.get("schedule", "?") for u in sched["unmanaged"]), ADOPT_HINT))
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
        if name == "panic":
            stop = self.emergency_stop(actor)
            if stop:
                msg = short(msg + " " + stop, 500)
        return {"ok": True, "message": msg}


# ---- manifest v2: health, image policy, Trinity calls ---------------------------------------------------------
def derive(token, label):
    return hmac.new(token.encode("utf-8"), label.encode("utf-8"), hashlib.sha256).hexdigest()


def event_signature(token, ts, body):
    return "v1=" + hmac.new(derive(token, EVENTS_LABEL).encode("utf-8"), ("%s." % ts).encode("utf-8") + body,
                            hashlib.sha256).hexdigest()


def verify_event(token, headers, body, now=None):
    """None when the event is Trinity's and fresh; otherwise why not."""
    ts, sig = headers.get("X-Trinity-Timestamp") or "", headers.get("X-Trinity-Signature") or ""
    if not token:
        return "no token"
    try:
        t = int(ts)
    except ValueError:
        return "no timestamp"
    if abs((now if now is not None else time.time()) - t) > EVENT_SKEW_SECONDS:
        return "stale timestamp"
    if not hmac.compare_digest(sig.encode(), event_signature(token, t, body).encode()):
        return "bad signature"
    return None


def worst(statuses):
    order = {"ok": 0, "degraded": 1, "down": 2}
    return max(statuses or ["ok"], key=lambda s: order.get(s, 2))


def health(cfg, audit_writable=True, now=None):
    """The add-on's health answer (Trinity's AddonHealth): controls as checks, the latest attestation as compliance."""
    now = time.time() if now is None else now
    checks = []
    reps = attest_reports(cfg["attest_dir"], 1)
    rep = reps[0] if reps else None
    every = current_settings(cfg)["values"].get("attest_every_minutes", 60)
    if rep is None:
        checks.append({"name": "attestation", "status": "degraded", "message": "no attestation report yet"})
        compliance = {"status": "unknown", "summary": "no attestation report yet"}
    else:
        summary = "%s on %s at %s: %s" % (
            str(rep.get("result", "?")).upper(), rep.get("host", "?"), ts_label(rep.get("generated_at")),
            count_text(rep.get("counts")))
        compliance = {"status": "pass" if rep.get("result") == "pass" else "fail", "summary": short(summary, 300)}
        try:
            age = now - calendar.timegm(time.strptime(rep.get("generated_at", "")[:19], "%Y-%m-%dT%H:%M:%S"))
        except ValueError:
            age = None
        if age is None or age > 3 * 60 * every:
            checks.append({"name": "attestation", "status": "degraded",
                           "message": "latest report is older than three runs (every %d min)" % every})
        else:
            checks.append({"name": "attestation", "status": "ok", "message": "fresh"})
    gw = gateway_installed(cfg) and os.path.isdir(cfg["etc"])
    off = gw and kill_switches(cfg["etc"])["gateway"]
    checks.append({"name": "gateway", "status": "ok" if gw and not off else "degraded",
                   "message": NOT_INSTALLED if not gw else ("write actions off (kill switch)" if off else "write actions on")})
    mode = egress_mode(cfg)
    checks.append({"name": "egress", "status": "ok" if mode == "enforce" else "degraded",
                   "message": NOT_INSTALLED if mode is None else mode})
    panic = read_json(cfg["panic_state"], {}) or {}
    checks.append({"name": "panic", "status": "degraded" if panic.get("active") else "ok",
                   "message": ("in force since " + ts_label(panic.get("at"))) if panic.get("active") else "clear"})
    checks.append({"name": "audit-log", "status": "ok" if audit_writable else "down",
                   "message": "writable" if audit_writable else "the panel audit log is not writable; changes are refused"})
    status = worst([ch["status"] for ch in checks])
    bad = [ch["name"] for ch in checks if ch["status"] != "ok"]
    return {"status": status, "message": ("needs attention: " + ", ".join(bad)) if bad else "all controls in place",
            "checks": checks, "compliance": compliance, "checked_at": now_iso()}


def image_profiles(cfg):
    """The allowed agent images: profiles.json {"mode": "enforce"|"observe", "allowed": [{"name", "image"}]}, where
    image is a glob on the image reference, plus the tag of the last hardened build (agent-image build.sh --record).
    None when neither exists on this host."""
    p = read_json(cfg.get("image_profiles") or "", None)
    rec = read_json(cfg.get("image_record") or "", None)
    if not isinstance(p, dict) and not isinstance(rec, dict):
        return None
    p = p if isinstance(p, dict) else {}
    allowed = [{"name": str(a.get("name") or a.get("image")), "image": str(a["image"])}
               for a in p.get("allowed", []) if isinstance(a, dict) and isinstance(a.get("image"), str) and a["image"]]
    if isinstance(rec, dict) and isinstance(rec.get("tag"), str) and rec["tag"]:
        allowed.append({"name": "last hardened build", "image": rec["tag"]})
    mode = p.get("mode") if p.get("mode") in ("enforce", "observe") else "enforce"
    return {"mode": mode, "allowed": allowed}


def decide_agent_start(cfg, subject):
    """The agent.start policy decision (Trinity add-on framework §e)."""
    subject = subject if isinstance(subject, dict) else {}
    image = subject.get("image")
    prof = image_profiles(cfg)
    if prof is None:
        return {"decision": "annotate", "reason": "no image profiles on this host",
                "annotations": {"determinity.image": "unchecked"}}
    if not image:
        # A missing container is recreated from Trinity's configured image; the next start is checked.
        return {"decision": "annotate", "reason": "the image is not known before the container exists",
                "annotations": {"determinity.image": "unknown"}}
    match = next((a for a in prof["allowed"] if fnmatch.fnmatchcase(str(image), a["image"])), None)
    if match:
        return {"decision": "allow", "reason": short("image %s matches profile %s" % (image, match["name"]), 300)}
    names = ", ".join(a["name"] for a in prof["allowed"]) or "none"
    reason = short("image %s matches no allowed image profile (allowed: %s)" % (image, names), 300)
    if prof["mode"] == "observe":
        return {"decision": "annotate", "reason": "observe mode: " + reason[:280],
                "annotations": {"determinity.image": "off-profile"}}
    return {"decision": "deny", "reason": reason}


def panel_agent_attestation(cfg, agent):
    """One agent's probes from the latest attestation (a per-agent panel on the agent's page in Trinity)."""
    reps = attest_reports(cfg["attest_dir"], 1)
    if not reps:
        return {"blocks": [{"id": "none", "kind": "markdown", "payload": {"markdown": "No attestation report yet."}}]}
    rep = reps[0]
    names = (agent, TRINITY_CONTAINER_PREFIX + agent)  # Trinity sends <name>; the attestation may record agent-<name>
    mine = [r for r in rep["probes"] if r.get("target") in names]
    info = next((a for a in rep.get("agents", []) if isinstance(a, dict) and a.get("name") in names), None)
    if not mine and info is None:
        return {"updated_at": rep.get("generated_at"), "summary": "%s was not in the latest attestation." % agent,
                "blocks": []}
    fails = sum(1 for r in mine if r.get("status") == "fail")
    gaps = sum(1 for r in mine if r.get("status") == "gap")
    rows = [[r.get("control", ""), r.get("id", ""), str(r.get("status", "")).upper(), short(r.get("evidence"))]
            for r in sorted(mine, key=lambda r: (STATUS_ORDER.get(r.get("status"), 4), r.get("id", "")))]
    tiles = [{"label": "Probes", "value": str(len(mine))},
             {"label": "Failures", "value": str(fails), "status": "bad" if fails else "good"},
             {"label": "Not installed", "value": str(gaps), "status": "bad" if gaps else "good"}]
    if info:
        tiles.append({"label": "Image", "value": short(info.get("image"), 60)})
    return {"updated_at": rep.get("generated_at"),
            "summary": "%d probe(s), %d failing, %d not installed here, from the run at %s." % (
                len(mine), fails, gaps, ts_label(rep.get("generated_at"))),
            "blocks": [{"id": "agent-kpi", "kind": "kpi", "title": "Attestation", "payload": {"tiles": tiles}},
                       {"id": "agent-probes", "kind": "table", "title": "Probes",
                        "payload": {"columns": ["Control", "Probe", "Status", "Evidence"], "rows": rows}}]}


AGENT_PANELS = {"attestation": panel_agent_attestation}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


def trinity_post(cfg, token, path, body, timeout=5):
    """POST to Trinity's add-on API as this add-on. Returns (status, json-or-None); (0, None) when unreachable."""
    base = (cfg.get("trinity_url") or "").rstrip("/")
    if not base or not token:
        return 0, None
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("X-Trinity-Addon", ADDON_ID)
    req.add_header("Authorization", "Bearer " + derive(token, INBOUND_LABEL))
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            raw = r.read(1024 * 1024)
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read(64 * 1024) or b"null")
        except ValueError:
            return e.code, None
    except (OSError, ValueError):
        return 0, None


TRINITY_CONTAINER_PREFIX = "agent-"  # Trinity names an agent's container agent-<name>


def trinity_agent_name(name):
    """The Trinity agent name for an attested target: determinity-attest records containers (agent-<name>)."""
    name = str(name or "")
    return name[len(TRINITY_CONTAINER_PREFIX):] if name.startswith(TRINITY_CONTAINER_PREFIX) else name


def attestation_reports_for_trinity(rep):
    """One Trinity report per attested agent: that agent's result and failures."""
    out = []
    for a in rep.get("agents", []):
        name = a.get("name") if isinstance(a, dict) else None
        if not name:
            continue
        mine = [r for r in rep.get("probes", []) if r.get("target") == name]
        name = trinity_agent_name(name)
        counts = {k: sum(1 for r in mine if r.get("status") == k) for k in ("pass", "fail", "gap", "skip")}
        result = "fail" if counts["fail"] or counts["gap"] else "pass"
        out.append({"agent_name": str(name)[:64], "report_type": "attestation.summary",
                    "title": short("Attestation %s on %s (%s)" % (result.upper(), rep.get("host", "?"),
                                                                ts_label(rep.get("generated_at"))), 300),
                    "payload": {"result": result, "host": rep.get("host"), "generated_at": rep.get("generated_at"),
                                "image": a.get("image"), "counts": counts,
                                "failures": [{"control": r.get("control"), "probe": r.get("id"), "status": r.get("status"),
                                              "evidence": short(r.get("evidence"), 300)}
                                             for r in mine if r.get("status") in ("fail", "gap")][:50]}})
    return out


def publish_attestation(cfg, token):
    """Publish the newest attestation onto each attested agent in Trinity, once per report. Returns what it did."""
    if not cfg.get("trinity_url"):
        return {"published": [], "skipped": "DP_TRINITY_URL is not set"}
    reps = attest_reports(cfg["attest_dir"], 1)
    if not reps:
        return {"published": [], "skipped": "no attestation report"}
    rep = reps[0]
    path = os.path.join(cfg["state"], "published.json")
    done = read_json(path, {}) or {}
    if done.get("report") != rep["_file"]:
        done = {"report": rep["_file"], "agents": {}}
    published, failed = [], {}
    for body in attestation_reports_for_trinity(rep):
        name = body["agent_name"]
        if name in done["agents"]:  # published, or not a Trinity agent
            continue
        status, answer = trinity_post(cfg, token, "/api/addon-api/v1/reports", body)
        if 200 <= status < 300:
            done["agents"][name] = "ok"
            published.append(name)
        elif status == 404:
            done["agents"][name] = "unknown agent"  # not a Trinity agent: do not retry this report for it
        else:
            failed[name] = status
    done["at"] = now_iso()
    write_atomic(path, done)
    return {"published": published, "failed": failed}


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

        def raw_body(self, limit=MAX_BODY):
            n = int(self.headers.get("Content-Length") or 0)
            if n > limit:
                raise Invalid("body too large")
            return self.rfile.read(n) if n else b""

        def body(self):
            raw = self.raw_body() or b"{}"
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
            if path == "/health":
                return self.send(200, health(panel.cfg, audit_writable=panel.audit is not None))
            if path.startswith("/agent-panels/") and path[14:] in AGENT_PANELS:
                agent = (self.headers.get("X-Trinity-Agent") or "").strip()
                if not agent:
                    return self.send(422, {"error": "X-Trinity-Agent is required"})
                return self.send(200, AGENT_PANELS[path[14:]](panel.cfg, agent[:64]))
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
            if path == "/events":
                return self.events()
            if path == "/hooks/agent-start":
                try:
                    return self.send(200, panel.agent_start(self.body()))
                except Invalid as exc:
                    return self.send(422, {"error": str(exc)})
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

        def events(self):
            try:
                raw = self.raw_body(MAX_EVENT_BODY)
            except Invalid as exc:
                return self.send(413, {"error": str(exc)})
            why = verify_event(panel.token(), self.headers, raw)
            if why:
                return self.send(401, {"error": "event refused: " + why})
            try:
                env = json.loads(raw)
            except ValueError:
                return self.send(422, {"error": "body is not JSON"})
            if not isinstance(env, dict):
                return self.send(422, {"error": "body is not an event"})
            delivery = self.headers.get("X-Trinity-Delivery") or env.get("id") or ""
            try:
                recorded = panel.record_event(env, delivery)
            except (OSError, RuntimeError) as exc:
                return self.send(503, {"error": "cannot record the event: %s" % type(exc).__name__})
            return self.send(200, {"ok": True, "duplicate": not recorded})

    return H


def publisher(panel, every=PUBLISH_EVERY_SECONDS):
    """Background: publish each new attestation onto its agents in Trinity."""
    while True:
        try:
            publish_attestation(panel.cfg, panel.token())
        except Exception as exc:  # noqa: BLE001 — never take the panel down
            sys.stderr.write("determinity-panel: report publish failed: %s\n" % type(exc).__name__)
        time.sleep(every)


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
    if cfg.get("trinity_url"):
        threading.Thread(target=publisher, args=(panel,), daemon=True).start()
    print("determinity-panel listening on %s:%d" % (cfg["listen"], cfg["port"]), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
