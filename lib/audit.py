#!/usr/bin/env python3
"""audit: one tamper-evident JSON event log for every determinity component. Standard library only.

Event schema (one JSON object per line, UTF-8, keys exactly these):

  ts               RFC 3339 UTC time with milliseconds, e.g. "2026-01-31T12:00:00.000Z"
  actor            who caused the event: "agent:<name>", "client:<ip>", "user:<id>", "system", ...
  agent            the agent concerned, or null
  component        "gateway", "egress-proxy", "panic", ... (the writer)
  action           what was attempted: an action name, "CONNECT host:port", "emergency-stop", ...
  params_sha256    sha256 hex of the canonical JSON of the parameters, or null (values are never logged here)
  decision         "allow", "refuse", "approved", "plan", "dry-run", "error", ... (non-empty string)
  ask_id           the approval request (operator-queue item) id, or null
  answerer         who answered that request, or null
  upstream_status  HTTP status (or similar integer) from the upstream call, or null when none was made
  prev_hash        the previous event's hash; "0" * 64 for the first event of a chain
  hash             sha256 hex of the canonical JSON of every other field (prev_hash included)

Optional field (absent unless the writer sets it, so events without it hash exactly as before):

  detail           a flat JSON object of component-specific facts, for
                   example the model gateway's mapped model, latency and token counts: integers, short strings,
                   booleans or null (no floats, so the canonical JSON is stable). Keys match [a-z0-9_]{1,32},
                   at most 32 of them. When present it is covered by hash like every other field.

Canonical JSON: sort_keys, separators (",", ":"), ensure_ascii=False, UTF-8. Because each hash covers prev_hash,
editing, deleting, inserting or reordering any line breaks the chain at that line; verify() names the first one.
Truncating the tail cannot be seen from the file alone: compare the last hash with a copy shipped off the host
(verify(anchor=...)), which is what the Vector/Alloy examples in layer/audit/ are for.

Writer: append-only (O_APPEND), exclusive flock across processes, a thread lock within one, fsync after every
event. It refuses to extend a file whose last line is not a valid event (AuditError), so a damaged chain is not
silently papered over. Rotation: rename the file (never copytruncate); the writer keeps the last hash in
<path>.chain and starts the new file from it, so rotated files verify as one chain in order.
"""
import argparse
import fcntl
import hashlib
import json
import os
import re
import sys
import threading
import time

FIELDS = ("ts", "actor", "agent", "component", "action", "params_sha256", "decision", "ask_id", "answerer",
          "upstream_status", "prev_hash", "hash")
GENESIS = "0" * 64
HEX64 = re.compile(r"[0-9a-f]{64}")
TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")
OPTIONAL_FIELDS = ("detail",)
MAX_FIELD = 1024  # characters per string field; longer values are cut with a marker
DETAIL_KEY = re.compile(r"[a-z0-9_]{1,32}")
MAX_DETAIL_KEYS = 32
_SENTINEL = object()


class AuditError(Exception):
    pass


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def params_sha256(params):
    """sha256 hex of the canonical JSON of params (None -> None)."""
    if params is None:
        return None
    return hashlib.sha256(canonical(params)).hexdigest()


def event_hash(event):
    body = {k: event.get(k) for k in FIELDS if k != "hash"}
    for k in OPTIONAL_FIELDS:
        if k in event:
            body[k] = event[k]
    return hashlib.sha256(canonical(body)).hexdigest()


def now_ts(t=None):
    t = time.time() if t is None else t
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % int((t % 1) * 1000)


def _clip(v):
    if v is None:
        return None
    s = str(v)
    return s if len(s) <= MAX_FIELD else s[:MAX_FIELD - 3] + "..."


def check_event(ev):
    """Return None if ev is a well-formed event (hash not checked here), else the reason."""
    if not isinstance(ev, dict):
        return "not a JSON object"
    keys = set(ev) - {k for k in OPTIONAL_FIELDS if k in ev}
    if keys != set(FIELDS):
        missing, extra = sorted(set(FIELDS) - keys), sorted(keys - set(FIELDS))
        return "fields differ from the schema (missing %s, extra %s)" % (missing or "none", extra or "none")
    if not isinstance(ev["ts"], str) or not TS_RE.fullmatch(ev["ts"]):
        return "ts is not an RFC 3339 UTC time with milliseconds"
    for k in ("actor", "component", "action", "decision"):
        if not isinstance(ev[k], str) or not ev[k]:
            return "%s must be a non-empty string" % k
    for k in ("agent", "ask_id", "answerer"):
        if ev[k] is not None and not isinstance(ev[k], str):
            return "%s must be a string or null" % k
    if ev["params_sha256"] is not None and not (isinstance(ev["params_sha256"], str) and HEX64.fullmatch(ev["params_sha256"])):
        return "params_sha256 must be 64 hex characters or null"
    us = ev["upstream_status"]
    if us is not None and (isinstance(us, bool) or not isinstance(us, int)):
        return "upstream_status must be an integer or null"
    for k in ("prev_hash", "hash"):
        if not isinstance(ev[k], str) or not HEX64.fullmatch(ev[k]):
            return "%s must be 64 hex characters" % k
    if "detail" in ev:
        d = ev["detail"]
        if not isinstance(d, dict) or len(d) > MAX_DETAIL_KEYS:
            return "detail must be an object with at most %d keys" % MAX_DETAIL_KEYS
        for k, v in d.items():
            if not DETAIL_KEY.fullmatch(k):
                return "detail key %r must match [a-z0-9_]{1,32}" % k[:40]
            if v is not None and not isinstance(v, (str, int, bool)):
                return "detail.%s must be an integer, string, boolean or null" % k
            if isinstance(v, str) and len(v) > MAX_FIELD:
                return "detail.%s is longer than %d characters" % (k, MAX_FIELD)
    return None


def _clip_detail(detail):
    if detail is None:
        return None
    out = {}
    for k, v in detail.items():
        out[k] = _clip(v) if isinstance(v, str) else v  # other types are checked, never coerced
    return out


def make_event(prev_hash, component, actor, action, decision, agent=None, params=_SENTINEL, params_hash=None,
               ask_id=None, answerer=None, upstream_status=None, ts=None, detail=None):
    ev = {
        "ts": ts or now_ts(), "actor": _clip(actor) or "-", "agent": _clip(agent), "component": _clip(component),
        "action": _clip(action) or "-", "decision": _clip(decision),
        "params_sha256": params_sha256(params) if params is not _SENTINEL else params_hash,
        "ask_id": _clip(ask_id), "answerer": _clip(answerer),
        "upstream_status": int(upstream_status) if upstream_status is not None else None,
        "prev_hash": prev_hash,
    }
    if detail is not None:
        ev["detail"] = _clip_detail(detail)
    ev["hash"] = event_hash(ev)
    bad = check_event(ev)
    if bad:
        raise AuditError("refusing to write a malformed event: " + bad)
    return ev


def _last_line(fd):
    """The last newline-terminated line of an open file (bytes), b"" if empty. Raises on a partial last line."""
    size = os.fstat(fd).st_size
    if size == 0:
        return b""
    pos, chunk, buf = size, 4096, b""
    while pos > 0:
        step = min(chunk, pos)
        pos -= step
        buf = os.pread(fd, step, pos) + buf
        if buf.count(b"\n") >= 2 or pos == 0:
            break
    if not buf.endswith(b"\n"):
        raise AuditError("the last line is incomplete (no newline): the chain is damaged")
    lines = buf[:-1].split(b"\n")
    return lines[-1]


class AuditWriter:
    def __init__(self, path, component, mode=0o640):
        self.path, self.component, self.mode = path, component, mode
        self.state = path + ".chain"
        self.lock = threading.Lock()

    def _prev_hash(self, fd):
        line = _last_line(fd)
        if not line:
            try:
                with open(self.state, encoding="ascii") as fh:
                    h = fh.read().strip()
                return h if HEX64.fullmatch(h) else GENESIS
            except OSError:
                return GENESIS
        try:
            ev = json.loads(line.decode("utf-8"))
        except ValueError:
            raise AuditError("the last line is not JSON: the chain is damaged; run determinity-audit-verify")
        bad = check_event(ev)
        if bad or event_hash(ev) != ev["hash"]:
            raise AuditError("the last event is invalid (%s): the chain is damaged; run determinity-audit-verify"
                             % (bad or "hash mismatch"))
        return ev["hash"]

    def write(self, actor, action, decision, **kw):
        """Append one event and fsync it. Returns the event. Raises AuditError or OSError on failure."""
        with self.lock:
            d = os.path.dirname(os.path.abspath(self.path))
            created = not os.path.exists(self.path)
            fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, self.mode)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                ev = make_event(self._prev_hash(fd), self.component, actor, action, decision, **kw)
                data = canonical(ev) + b"\n"
                if os.write(fd, data) != len(data):
                    raise AuditError("short write to the audit log")
                os.fsync(fd)
                tmp = self.state + ".tmp"
                with open(tmp, "w", encoding="ascii") as fh:
                    fh.write(ev["hash"] + "\n")
                os.replace(tmp, self.state)
            finally:
                os.close(fd)  # also releases the flock
            if created:
                dfd = os.open(d, os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            return ev


def verify(paths, start_hash=GENESIS, anchor=None):
    """Verify one chain spread over paths (in order). Returns a dict:
    {"ok": bool, "events": n, "last_hash": h, "error": None | {"file", "line", "reason"}}."""
    prev, n = start_hash, 0
    for path in paths:
        try:
            fh = open(path, "rb")
        except OSError as exc:
            return {"ok": False, "events": n, "last_hash": prev, "error": {"file": path, "line": 0, "reason": "cannot read: %s" % exc}}
        with fh:
            lineno = 0
            for raw in fh:
                lineno += 1
                err = lambda reason: {"ok": False, "events": n, "last_hash": prev,
                                      "error": {"file": path, "line": lineno, "reason": reason}}
                if not raw.endswith(b"\n"):
                    return err("incomplete last line (no newline)")
                try:
                    ev = json.loads(raw.decode("utf-8"))
                except ValueError:
                    return err("not valid JSON")
                bad = check_event(ev)
                if bad:
                    return err(bad)
                if ev["prev_hash"] != prev:
                    return err("prev_hash does not match the previous event's hash (a line was deleted, inserted or moved)")
                if event_hash(ev) != ev["hash"]:
                    return err("hash does not match the event's content (the line was edited)")
                prev, n = ev["hash"], n + 1
    if anchor is not None and prev != anchor:
        return {"ok": False, "events": n, "last_hash": prev,
                "error": {"file": paths[-1] if paths else "", "line": 0,
                          "reason": "last hash %s does not match the anchor %s (events were removed from the end, or the file was replaced)" % (prev[:12], anchor[:12])}}
    return {"ok": True, "events": n, "last_hash": prev, "error": None}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="determinity-audit-verify",
                                 description="Verify a determinity audit log's hash chain; report the first broken link.")
    ap.add_argument("files", nargs="+", help="audit files of one chain, oldest first (rotated files, then the live one)")
    ap.add_argument("--start-hash", default=GENESIS, help="prev_hash expected on the first event (default: 64 zeros)")
    ap.add_argument("--anchor", help="hash the last event must have (from an off-host copy): detects a cut tail")
    ap.add_argument("--json", action="store_true", help="print the result as JSON")
    a = ap.parse_args(argv)
    for h in (a.start_hash, a.anchor):
        if h is not None and not HEX64.fullmatch(h):
            print("determinity-audit-verify: hashes must be 64 lowercase hex characters", file=sys.stderr)
            return 2
    res = verify(a.files, a.start_hash, a.anchor)
    if a.json:
        print(json.dumps(res, sort_keys=True))
    elif res["ok"]:
        print("OK: %d events, chain intact, last hash %s" % (res["events"], res["last_hash"]))
    else:
        e = res["error"]
        print("BROKEN: %s line %d: %s (%d events verified before it)" % (e["file"], e["line"], e["reason"], res["events"]))
    if not res["ok"] and res["error"]["reason"].startswith("cannot read"):
        return 2
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
