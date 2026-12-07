#!/usr/bin/env python3
"""Tests for determinity-panel and determinity-panel-apply. Standard library only; run from this folder."""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
from unittest import mock
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import determinity_panel as dp  # noqa: E402


def load_applier():
    loader = importlib.machinery.SourceFileLoader("panel_apply", os.path.join(HERE, "determinity-panel-apply"))
    spec = importlib.util.spec_from_loader("panel_apply", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


apply_mod = load_applier()


def wjson(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        json.dump(obj, fh)


def wlines(path, objs):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        for o in objs:
            fh.write(json.dumps(o) + "\n")


def report(ts, result="pass", fail=0, host="agent-host"):
    probes = [{"id": "egress-deny", "control": "C2", "target": "ops-bot", "status": "pass", "evidence": "blocked", "ms": 12},
              {"id": "gateway-write", "control": "C4", "target": "host", "status": "pass", "evidence": "refused 403", "ms": 30}]
    probes += [{"id": "image-pin", "control": "C7", "target": "ops-bot", "status": "fail", "evidence": "tag not pinned", "ms": 4}] * fail
    return {"schema": 1, "generated_at": ts, "host": host, "result": result, "versions": {},
            "agents": [{"name": "ops-bot", "image": "trinity-agent:1.2", "profiles": "python,kubectl"}],
            "counts": {"pass": 2, "fail": fail, "skip": 0}, "probes": probes}


def make_fixture(root):
    """A small but complete host: two attestation runs, gateway catalogue + ACL + audit, egress config + audit."""
    cfg = {"etc": root + "/etc", "state": root + "/state", "attest_dir": root + "/attest",
           "panic_state": root + "/addon/panic.json",
           "gateway_actions": root + "/etc/gateway/actions.json", "gateway_acl": root + "/etc/gateway/acl.json",
           "gateway_audit": root + "/var/gateway/audit.jsonl", "egress_config": root + "/etc/egress-proxy/config.json",
           "egress_audit": root + "/var/egress-proxy/audit.jsonl", "token_file": root + "/token"}
    wjson(cfg["attest_dir"] + "/attest-20261204T100000Z.json", report("2026-12-04T10:00:00Z", "fail", 1))
    wjson(cfg["attest_dir"] + "/attest-20261205T100000Z.json", report("2026-12-05T10:00:00Z"))
    wjson(cfg["gateway_actions"], {
        "_comment": "ignored",
        "list_pods": {"kind": "read", "type": "kubectl", "data_class": "internal", "describe": "List pods in a namespace"},
        "restart_deploy": {"kind": "write", "type": "kubectl", "data_class": "internal", "describe": "Restart a deployment",
                           "approvals_required": 2}})
    wjson(cfg["gateway_acl"], {"agents": {"ops-bot": {"actions": ["list_pods", "restart_deploy"], "clearance": ["internal"]}}})
    wlines(cfg["gateway_audit"], [
        {"ts": "2026-12-05T09:00:00Z", "agent": "ops-bot", "action": "list_pods", "decision": "allow", "upstream_status": 200},
        {"ts": "2026-12-05T09:01:00Z", "agent": "ops-bot", "action": "restart_deploy", "decision": "refuse", "upstream_status": None}])
    wjson(cfg["egress_config"], {"mode": "observe", "clients": [
        {"name": "ops-bot", "sources": ["172.28.0.10"], "allow": ["api.example.com"], "ports": [443]}]})
    wlines(cfg["egress_audit"], [
        {"ts": "2026-12-05T09:02:00Z", "component": "egress-proxy", "agent": "ops-bot", "action": "CONNECT pypi.org:443", "decision": "observe"},
        {"ts": "2026-12-05T09:03:00Z", "component": "egress-proxy", "agent": "ops-bot", "action": "CONNECT pypi.org:443", "decision": "observe"},
        {"ts": "2026-12-05T09:04:00Z", "component": "egress-proxy", "agent": "ops-bot", "action": "CONNECT api.example.com:443", "decision": "allow"}])
    os.makedirs(cfg["etc"], exist_ok=True)
    with open(cfg["token_file"], "w") as fh:
        fh.write("test-token\n")
    return cfg


def block(panel, bid):
    return next(b for b in panel["blocks"] if b["id"] == bid)


class Panels(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.cfg = make_fixture(self.root)

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_every_panel_uses_only_data_block_kinds(self):
        allowed = {"table", "kpi", "markdown", "timeline", "json", "chart", "diagram"}
        for name, fn in dp.PANELS.items():
            out = fn(self.cfg)
            self.assertLessEqual(len(out["blocks"]), 30, name)
            for b in out["blocks"]:
                self.assertIn(b["kind"], allowed, name)
                self.assertTrue(b["id"])
            json.dumps(out)

    def test_overview_reads_live_controls(self):
        out = dp.panel_overview(self.cfg)
        tiles = {t["label"]: t for t in block(out, "status")["payload"]["tiles"]}
        self.assertEqual(tiles["Attestation"]["value"], "PASS")
        self.assertEqual(tiles["Egress"]["value"], "observe")
        self.assertEqual(tiles["Gateway writes"]["value"], "on")
        self.assertEqual(tiles["Panic"]["value"], "clear")
        open(self.cfg["etc"] + "/gateway.disable", "w").close()
        wjson(self.cfg["panic_state"], {"active": True, "at": "2026-12-05T11:00:00Z"})
        tiles = {t["label"]: t for t in block(dp.panel_overview(self.cfg), "status")["payload"]["tiles"]}
        self.assertEqual(tiles["Gateway writes"]["value"], "OFF")
        self.assertEqual(tiles["Panic"]["value"], "ACTIVE")

    def test_overview_without_any_report(self):
        shutil.rmtree(self.cfg["attest_dir"])
        out = dp.panel_overview(self.cfg)
        self.assertEqual(block(out, "status")["payload"]["tiles"][0]["value"], "none yet")

    def test_attestation_latest_first_and_history(self):
        out = dp.panel_attestation(self.cfg)
        self.assertEqual(out["updated_at"], "2026-12-05T10:00:00Z")
        self.assertEqual(len(block(out, "history")["payload"]["events"]), 2)
        chart = block(out, "trend")["payload"]
        self.assertEqual((chart["series"][1]["label"], chart["series"][1]["data"]), ("fail", [1, 0]))  # fail counts, oldest first
        rows = block(out, "probes")["payload"]["rows"]
        self.assertEqual(rows[0][1], "egress-deny")

    def test_attestation_puts_failures_first(self):
        wjson(self.cfg["attest_dir"] + "/attest-20261206T100000Z.json", report("2026-12-06T10:00:00Z", "fail", 1))
        rows = block(dp.panel_attestation(self.cfg), "probes")["payload"]["rows"]
        self.assertEqual(rows[0][3], "FAIL")

    def test_gateway_catalogue_acl_and_decisions(self):
        out = dp.panel_gateway(self.cfg)
        actions = block(out, "actions")["payload"]["rows"]
        self.assertEqual([r[0] for r in actions], ["list_pods", "restart_deploy"])
        self.assertEqual(actions[1][4], "2 approval(s)")
        self.assertEqual(block(out, "decisions")["payload"]["rows"][0][2], "restart_deploy")  # newest first
        self.assertEqual(block(out, "acl")["payload"]["rows"][0][0], "ops-bot")

    def test_egress_observe_report(self):
        out = dp.panel_egress(self.cfg)
        self.assertEqual(block(out, "observe")["payload"]["rows"], [["ops-bot", "pypi.org:443", "2"]])
        self.assertIn("observe-note", [b["id"] for b in out["blocks"]])

    def test_agents_from_latest_report(self):
        rows = block(dp.panel_agents(self.cfg), "agents")["payload"]["rows"]
        self.assertEqual(rows, [["ops-bot", "trinity-agent:1.2", "python,kubectl", "1 / 0 / 0 / 0"]])

    def test_tail_skips_cut_and_broken_lines(self):
        p = self.root + "/t.jsonl"
        with open(p, "w") as fh:
            fh.write('{"a": 1}\nnot json\n{"a": 2}\n')
        self.assertEqual(dp.tail_jsonl(p), [{"a": 1}, {"a": 2}])
        self.assertEqual(dp.tail_jsonl(self.root + "/missing"), [])


class Settings(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.cfg = make_fixture(self.root)
        self.panel = dp.Panel(self.cfg)

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_validate(self):
        bad = [{}, {"nope": 1}, {"egress_mode": "off"}, {"attest_every_minutes": 5}, {"attest_every_minutes": True},
               {"nav_subtitle": "x" * 41}, {"nav_subtitle": "a\nb"}, {"gateway_writes": 1}]
        for v in bad:
            with self.assertRaises(dp.Invalid, msg=v):
                dp.validate(v)
        self.assertEqual(dp.validate({"nav_subtitle": "  with Acme "}), {"nav_subtitle": "with Acme"})

    def test_current_values_come_from_the_controls(self):
        out = dp.current_settings(self.cfg)
        self.assertEqual(out["values"]["egress_mode"], "observe")
        self.assertEqual(out["values"]["gateway_writes"], "on")
        self.assertEqual(out["values"]["host"], "agent-host")

    def test_put_records_desired_request_and_audit(self):
        out = self.panel.put_settings({"egress_mode": "enforce", "attest_every_minutes": 30}, "admin")
        self.assertIn("has not applied it yet", out["note"])
        desired = json.load(open(self.cfg["state"] + "/desired.json"))
        self.assertEqual(desired["values"], {"egress_mode": "enforce", "attest_every_minutes": 30})
        req = json.load(open(self.cfg["state"] + "/requests/apply.request"))
        self.assertEqual(req["keys"], ["attest_every_minutes", "egress_mode"])
        ev = [json.loads(l) for l in open(self.cfg["state"] + "/panel-audit.jsonl")]
        self.assertEqual((ev[-1]["action"], ev[-1]["actor"]), ("settings", "user:admin"))
        self.assertNotIn("enforce", json.dumps(ev))  # values are hashed, never logged

    def test_actions_are_request_files(self):
        self.assertTrue(self.panel.action("panic", "admin")["ok"])
        self.assertTrue(os.path.exists(self.cfg["state"] + "/requests/panic.request"))
        self.assertIsNone(self.panel.action("rm-rf", "admin"))


class Http(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp()
        cls.cfg = make_fixture(cls.root)
        cls.srv = dp.ThreadingHTTPServer(("127.0.0.1", 0), dp.make_handler(dp.Panel(cls.cfg)))
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]
        dp.sys.stdout = open(os.devnull, "w")
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        dp.sys.stdout = sys.__stdout__
        shutil.rmtree(cls.root)

    def call(self, method, path, token="test-token", body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        req.add_header("X-Trinity-Actor", "admin")
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_healthz_is_open_everything_else_needs_the_token(self):
        self.assertEqual(self.call("GET", "/healthz", token=None)[0], 200)
        for m, p in (("GET", "/panels/overview"), ("GET", "/settings"), ("PUT", "/settings"), ("POST", "/actions/panic")):
            self.assertEqual(self.call(m, p, token=None)[0], 401, p)
            self.assertEqual(self.call(m, p, token="wrong")[0], 401, p)

    def test_panels_settings_actions(self):
        self.assertEqual(self.call("GET", "/panels/egress")[0], 200)
        self.assertEqual(self.call("GET", "/panels/nope")[0], 404)
        self.assertEqual(self.call("GET", "/settings")[1]["values"]["egress_mode"], "observe")
        status, body = self.call("PUT", "/settings", body={"values": {"egress_mode": "loose"}})
        self.assertEqual((status, body["error"]), (422, "egress_mode: one of enforce, observe"))
        self.assertEqual(self.call("PUT", "/settings", body={"values": {"nav_subtitle": "with Acme"}})[0], 200)
        self.assertEqual(self.call("POST", "/actions/attest-now", body={})[0], 200)
        self.assertEqual(self.call("POST", "/actions/other", body={})[0], 404)


class Apply(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        r = self.root
        wjson(r + "/etc/determinity/egress-proxy/config.json", {"mode": "observe", "clients": []})
        os.makedirs(r + "/var/lib/determinity-panel/requests")
        self.calls = []

    def tearDown(self):
        shutil.rmtree(self.root)

    def applier(self, **kw):
        a = apply_mod.argparse.Namespace(root=self.root, dry_run=False, trinity_url="http://127.0.0.1:9",
                                         trinity_token_file=None, **kw)
        ap = apply_mod.Applier(a)
        ap.run_cmd = lambda argv, timeout=120: (self.calls.append(argv) or (True, "ok"))
        return ap

    def request(self, name, values=None, keys=None):
        if values is not None:
            wjson(self.root + "/var/lib/determinity-panel/desired.json", {"values": values, "saved_at": "2026-12-05T10:00:00.000Z"})
        wjson(self.root + "/var/lib/determinity-panel/requests/%s.request" % name, {"actor": "admin", "keys": keys})

    def test_apply_settings(self):
        self.request("apply", {"gateway_writes": "off", "egress_mode": "enforce", "attest_every_minutes": 30})
        out = self.applier().process()
        self.assertTrue(all(o["ok"] for o in out), out)
        self.assertTrue(os.path.exists(self.root + "/etc/determinity/gateway.disable"))
        self.assertEqual(json.load(open(self.root + "/etc/determinity/egress-proxy/config.json"))["mode"], "enforce")
        self.assertIn("OnUnitActiveSec=30min", open(self.root + apply_mod.TIMER_DROPIN).read())
        self.assertIn(["systemctl", "try-reload-or-restart", "determinity-egress-proxy.service"], self.calls)
        applied = json.load(open(self.root + "/var/lib/determinity-panel/applied.json"))
        self.assertEqual(applied["values"]["egress_mode"], "enforce")
        self.assertFalse(os.listdir(self.root + "/var/lib/determinity-panel/requests"))
        ev = [json.loads(l) for l in open(self.root + apply_mod.AUDIT)]
        self.assertEqual(ev[0]["actor"], "user:admin")
        self.request("apply", {"gateway_writes": "on"})
        self.applier().process()
        self.assertFalse(os.path.exists(self.root + "/etc/determinity/gateway.disable"))

    def test_subtitle_failure_is_recorded_not_raised(self):
        self.request("apply", {"nav_subtitle": "with Acme"})
        out = self.applier().process()
        self.assertFalse(out[0]["ok"])
        applied = json.load(open(self.root + "/var/lib/determinity-panel/applied.json"))
        self.assertFalse(applied["results"]["nav_subtitle"]["ok"])

    def test_panic_runs_before_other_requests(self):
        self.request("attest")
        self.request("panic")
        self.applier().process()
        self.assertEqual(self.calls[0][-1], "--json")
        self.assertTrue(self.calls[0][0].endswith("determinity-panic"))
        self.assertEqual(self.calls[1][:2], ["systemctl", "start"])

    def test_apply_never_writes_through_a_link_in_the_state_dir(self):
        # review H1: the state dir is the panel uid's; a link planted under the old temp name, or in place of
        # applied.json, must not make root write (or chmod) the link's target
        state = self.root + "/var/lib/determinity-panel"
        victim = self.root + "/victim"
        with open(victim, "w") as fh:
            fh.write("SECRET")
        os.chmod(victim, 0o600)
        os.symlink(victim, state + "/applied.json.panel-tmp")
        wjson(state + "/applied.json", {"values": {}, "results": {"a /var/lib/determinity-panel/evil.so b": 1}})
        self.request("apply", {"gateway_writes": "off"}, keys=[])
        out = self.applier().process()
        self.assertTrue(all(o["ok"] for o in out), out)
        self.assertEqual(open(victim).read(), "SECRET")
        self.assertEqual(os.stat(victim).st_mode & 0o777, 0o600)
        applied = json.load(open(state + "/applied.json"))
        self.assertNotIn("a /var/lib/determinity-panel/evil.so b", applied["results"])  # unknown keys are dropped
        # a link in place of applied.json is replaced, not followed
        os.symlink(victim, state + "/applied.json.new")
        os.replace(state + "/applied.json.new", state + "/applied.json")
        self.request("apply", {"gateway_writes": "off"}, keys=[])
        self.applier().process()
        self.assertEqual(open(victim).read(), "SECRET")
        self.assertFalse(os.path.islink(state + "/applied.json"))
        self.assertEqual([n for n in os.listdir(state) if n.endswith(".panel-tmp") and not os.path.islink(state + "/" + n)], [])

    def test_apply_does_not_read_desired_through_a_link(self):
        state = self.root + "/var/lib/determinity-panel"
        wjson(self.root + "/host-file.json", {"values": {"gateway_writes": "off"}})
        os.symlink(self.root + "/host-file.json", state + "/desired.json")
        self.request("apply")
        self.assertEqual(self.applier().process(), [])
        self.assertFalse(os.path.exists(self.root + "/etc/determinity/gateway.disable"))

    def test_apply_rechecks_values_against_the_panel_schema(self):
        # review M4: desired.json is panel-writable, so the root applier checks each value itself
        self.request("apply", {"egress_mode": "bogus", "attest_every_minutes": -5, "gateway_writes": "maybe",
                               "nav_subtitle": "x" * 41})
        out = self.applier().process()
        self.assertEqual(len(out), 4)
        self.assertFalse(any(o["ok"] for o in out), out)
        self.assertEqual(json.load(open(self.root + "/etc/determinity/egress-proxy/config.json"))["mode"], "observe")
        self.assertFalse(os.path.exists(self.root + apply_mod.TIMER_DROPIN))
        self.assertEqual(self.calls, [])
        for k, rule in dp.SCHEMA.items():  # the applier's copy matches the panel's schema at the edges
            if rule["type"] == "integer":
                for v, want in ((rule["minimum"], True), (rule["maximum"], True), (rule["minimum"] - 1, False),
                                (rule["maximum"] + 1, False), (True, False), ("30", False)):
                    self.assertEqual(apply_mod.Applier.check_value(k, v), want, (k, v))
            elif "enum" in rule:
                for v in rule["enum"]:
                    self.assertTrue(apply_mod.Applier.check_value(k, v), (k, v))
                self.assertFalse(apply_mod.Applier.check_value(k, "other"))
            else:
                self.assertTrue(apply_mod.Applier.check_value(k, "a" * rule["maxLength"]))
                self.assertFalse(apply_mod.Applier.check_value(k, "a" * (rule["maxLength"] + 1)))
                self.assertFalse(apply_mod.Applier.check_value(k, "a\nb"))

    def test_init_creates_token_and_trinity_copy(self):
        manifest = os.path.join(HERE, "addon-manifest.json")
        steps = self.applier().init("/etc/trinity/addons.d", manifest)
        tok = open(self.root + apply_mod.TOKEN).read().strip()
        self.assertGreaterEqual(len(tok), 32)
        self.assertEqual(open(self.root + "/etc/trinity/addons.d/determinity.token").read().strip(), tok)
        self.assertEqual(oct(os.stat(self.root + apply_mod.TOKEN).st_mode & 0o777), "0o600")
        self.assertTrue(os.path.exists(self.root + "/etc/trinity/addons.d/determinity.json"))
        self.assertEqual(oct(os.stat(self.root + "/etc/trinity/addons.d/determinity.token").st_mode & 0o777), "0o400")
        self.applier().init("/etc/trinity/addons.d", manifest)  # a second run keeps the token
        self.assertEqual(open(self.root + apply_mod.TOKEN).read().strip(), tok)
        self.assertTrue(any("token created" in s for s in steps))

    def test_init_never_chmods_or_chowns_through_a_link_in_the_state_dir(self):
        # review r2 (lead N1, principal determinity-panel-apply:303): the panel uid owns the state dir and can put
        # a link in place of requests/; a re-run of --init must not make the link's target 0750 / uid 10003
        manifest = os.path.join(HERE, "addon-manifest.json")
        state = self.root + "/var/lib/determinity-panel"
        victim = self.root + "/etc/shadowdir"
        os.makedirs(victim)
        os.chmod(victim, 0o700)
        os.rmdir(state + "/requests")
        os.symlink(victim, state + "/requests")
        chowned = []
        with mock.patch.object(apply_mod.os, "chown", lambda p, u, g, **kw: chowned.append(p)):
            with self.assertRaises(SystemExit) as cm:
                self.applier().init("/etc/trinity/addons.d", manifest)
        self.assertIn("link or not a directory", str(cm.exception))
        self.assertEqual(oct(os.stat(victim).st_mode & 0o777), "0o700")
        self.assertTrue(os.path.islink(state + "/requests"))
        self.assertFalse([p for p in chowned if not isinstance(p, int) and os.path.realpath(str(p)) == victim])
        self.assertFalse(os.path.exists(self.root + apply_mod.TOKEN))  # stops before anything else
        os.unlink(state + "/requests")
        with open(state + "/requests", "w") as fh:  # a file in place of the directory is refused the same way
            fh.write("x")
        with self.assertRaises(SystemExit):
            self.applier().init("/etc/trinity/addons.d", manifest)
        os.unlink(state + "/requests")
        os.chmod(state, 0o700)
        self.applier().init("/etc/trinity/addons.d", manifest)  # a missing requests/ is created, both 0750
        for d in (state, state + "/requests"):
            self.assertTrue(stat.S_ISDIR(os.lstat(d).st_mode))
            self.assertEqual(oct(os.stat(d).st_mode & 0o777), "0o750")

    def test_init_creates_the_trinity_token_copy_0400_from_the_start(self):
        # review r2 (lead N2): the final mode is set again later, so pin the mode the temp file is created with
        seen = []
        real_chmod = os.chmod

        def spy(path, mode, *a, **kw):
            if isinstance(path, str) and path.endswith("determinity.token.tmp"):
                seen.append(os.stat(path).st_mode & 0o777)
            return real_chmod(path, mode, *a, **kw)
        with mock.patch.object(apply_mod.os, "chmod", spy):
            self.applier().init("/etc/trinity/addons.d", os.path.join(HERE, "addon-manifest.json"))
        self.assertEqual(seen, [0o400])


class Manifest(unittest.TestCase):
    def test_manifest_matches_the_service(self):
        m = json.load(open(os.path.join(HERE, "addon-manifest.json")))
        self.assertEqual(m["manifest_version"], 2)
        self.assertEqual({p["id"] for p in m["panels"]}, set(dp.PANELS))
        self.assertEqual({p["id"] for p in m["agent_panels"]}, set(dp.AGENT_PANELS))
        for p in m["agent_panels"]:
            self.assertEqual(p["path"], "/agent-panels/" + p["id"])
        self.assertEqual(m["health"]["path"], "/health")
        self.assertEqual(m["events"], {"path": "/events", "types": ["audit.recorded"]})
        self.assertEqual([(h["site"], h["path"], h["failure_mode"]) for h in m["policy_hooks"]],
                         [("agent.start", "/hooks/agent-start", "fail_closed")])
        self.assertEqual(m["reports"], {"publish": True})
        self.assertEqual(m["platform"], ["emergency_stop"])
        self.assertTrue(m["token_file"], "events, reports and platform need the shared token")
        props = m["settings"]["schema"]["properties"]
        self.assertEqual(set(props) - {"host"}, set(dp.SCHEMA))
        for k, rule in dp.SCHEMA.items():
            for key in ("minimum", "maximum", "maxLength"):
                self.assertEqual(props[k].get(key), rule.get(key), (k, key))
            if "enum" in rule:  # the manifest also offers "not installed", a status the panel shows and never saves
                self.assertEqual(props[k]["enum"], rule["enum"] + [dp.NOT_INSTALLED], k)
        for a in m["actions"]:
            self.assertEqual(a["path"], "/actions/" + a["id"])
            if a.get("danger"):
                self.assertTrue(a["confirm_text"])


# ---- manifest v2: Trinity's add-on framework ------------------------------------------------------------------
import hashlib  # noqa: E402
import hmac  # noqa: E402
import time  # noqa: E402
from http.server import BaseHTTPRequestHandler  # noqa: E402


def trinity_derive(token, label):
    """Trinity's side of the key derivation (services/addon_identity.py), written out independently."""
    return hmac.new(token.encode(), label.encode(), hashlib.sha256).hexdigest()


def trinity_sign(token, ts, body):
    key = trinity_derive(token, "trinity-addon-events-v1")
    return "v1=" + hmac.new(key.encode(), ("%d." % ts).encode() + body, hashlib.sha256).hexdigest()


class ManifestVersions(unittest.TestCase):
    def setUp(self):
        self.base = json.load(open(os.path.join(HERE, "addon-manifest.json")))

    def test_v1_manifest_keeps_the_v1_surface_only(self):
        v1 = apply_mod.v1_manifest(self.base)
        self.assertEqual(v1["manifest_version"], 1)
        for k in apply_mod.V2_FIELDS:
            self.assertNotIn(k, v1)
        self.assertEqual([p["id"] for p in v1["panels"]], [p["id"] for p in self.base["panels"]])
        panic = next(a for a in v1["actions"] if a["id"] == "panic")
        self.assertNotIn("Trinity", panic["description"])
        self.assertEqual(self.base["manifest_version"], 2, "the packaged manifest is not changed")

    def test_rootless_drops_the_emergency_stop_with_panic(self):
        m = apply_mod.rootless_manifest(self.base, attest_available=True)
        self.assertNotIn("platform", m)
        self.assertEqual(m["policy_hooks"], self.base["policy_hooks"])
        self.assertIn("platform", self.base)

    def test_init_writes_the_requested_manifest_version(self):
        root = tempfile.mkdtemp()
        try:
            for version in (1, 2):
                args = apply_mod.argparse.Namespace(root=root, dry_run=False, trinity_url="", rootless=False)
                a = apply_mod.Applier(args)
                a.run_cmd = lambda argv: (True, "")
                a.init("/addons.d", os.path.join(HERE, "addon-manifest.json"), manifest_version=version)
                m = json.load(open(os.path.join(root, "addons.d", "determinity.json")))
                self.assertEqual(m["manifest_version"], version)
        finally:
            shutil.rmtree(root)


class FakeTrinityGet:
    """A Trinity that answers GET with a fixed status and JSON body."""

    def __init__(self, status, body):
        outer = self
        self.paths = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.paths.append((self.path, self.headers.get("Authorization")))
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.srv = dp.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class ManifestDetection(unittest.TestCase):
    def detect(self, status, body):
        fake = FakeTrinityGet(status, body)
        try:
            out = apply_mod.detect_manifest_version(fake.url)
            self.assertEqual(fake.paths, [("/api/addon-api/v1/whoami", None)])  # no secret is sent
            return out
        finally:
            fake.close()

    def test_the_frameworks_own_refusal_means_v2(self):
        version, why = self.detect(401, {"detail": "add-on credentials required"})
        self.assertEqual(version, 2)
        self.assertIn("add-on API", why)

    def test_no_addon_api_means_v1(self):
        version, why = self.detect(404, {"detail": "Not Found"})
        self.assertEqual(version, 1)
        self.assertIn("404", why)

    def test_another_401_is_not_the_framework(self):
        # e.g. a proxy in front of Trinity that wants its own login
        self.assertEqual(self.detect(401, {"detail": "Not authenticated"})[0], 1)
        self.assertEqual(self.detect(200, {"ok": True})[0], 1)

    def test_unreachable_means_v1_with_the_reason(self):
        version, why = apply_mod.detect_manifest_version("http://127.0.0.1:9", timeout=2)
        self.assertEqual(version, 1)
        self.assertIn("could not reach", why)

    def init_with(self, trinity_url, manifest_version=None):
        root = tempfile.mkdtemp()
        try:
            args = apply_mod.argparse.Namespace(root=root, dry_run=False, trinity_url=trinity_url, rootless=False)
            a = apply_mod.Applier(args)
            a.run_cmd = lambda argv: (True, "")
            steps = a.init("/addons.d", os.path.join(HERE, "addon-manifest.json"), manifest_version=manifest_version)
            return steps, json.load(open(os.path.join(root, "addons.d", "determinity.json")))
        finally:
            shutil.rmtree(root)

    def test_init_writes_v2_only_where_the_framework_answers_and_logs_why(self):
        fake = FakeTrinityGet(401, {"detail": "add-on credentials required"})
        try:
            steps, m = self.init_with(fake.url)
        finally:
            fake.close()
        self.assertEqual(m["manifest_version"], 2)
        self.assertTrue(steps[0].startswith("manifest v2 (detected): "), steps[0])
        fake = FakeTrinityGet(404, {"detail": "Not Found"})
        try:
            steps, m = self.init_with(fake.url)
        finally:
            fake.close()
        self.assertEqual(m["manifest_version"], 1)
        self.assertNotIn("health", m)
        self.assertTrue(steps[0].startswith("manifest v1 (detected): "), steps[0])

    def test_the_flag_overrides_detection_without_asking(self):
        fake = FakeTrinityGet(404, {"detail": "Not Found"})
        try:
            steps, m = self.init_with(fake.url, manifest_version=2)
            self.assertEqual(fake.paths, [])
        finally:
            fake.close()
        self.assertEqual(m["manifest_version"], 2)
        self.assertEqual(steps[0], "manifest v2 (--manifest-version)")

    def test_the_cli_default_is_detection(self):
        seen = {}
        real = apply_mod.Applier.init

        def spy(self, addons_dir, manifest, manifest_version=None):
            seen["v"] = manifest_version
            return []
        apply_mod.Applier.init = spy
        try:
            apply_mod.main(["--init", "--root", tempfile.gettempdir(), "--trinity-url", "http://127.0.0.1:9"])
            self.assertIsNone(seen["v"])
            apply_mod.main(["--init", "--root", tempfile.gettempdir(), "--manifest-version", "1"])
            self.assertEqual(seen["v"], 1)
        finally:
            apply_mod.Applier.init = real


class Health(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.cfg = make_fixture(self.root)

    def tearDown(self):
        shutil.rmtree(self.root)

    def at(self, iso):
        return dp.calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))

    def test_compliance_comes_from_the_latest_attestation(self):
        h = dp.health(self.cfg, now=self.at("2026-12-05T10:30:00Z"))
        self.assertEqual(h["compliance"]["status"], "pass")
        self.assertIn("2 pass, 0 fail", h["compliance"]["summary"])
        checks = {c["name"]: c for c in h["checks"]}
        self.assertEqual(checks["attestation"]["status"], "ok")
        self.assertEqual(checks["egress"]["status"], "degraded")  # the fixture is in observe mode
        self.assertEqual(h["status"], "degraded")
        self.assertIn("egress", h["message"])

    def test_a_failing_attestation_fails_compliance(self):
        wjson(self.cfg["attest_dir"] + "/attest-20261206T100000Z.json", report("2026-12-06T10:00:00Z", "fail", 1))
        self.assertEqual(dp.health(self.cfg, now=self.at("2026-12-06T10:05:00Z"))["compliance"]["status"], "fail")

    def test_a_stale_attestation_degrades(self):
        checks = {c["name"]: c for c in dp.health(self.cfg, now=self.at("2026-12-06T10:00:00Z"))["checks"]}
        self.assertEqual(checks["attestation"]["status"], "degraded")

    def test_no_report_is_unknown_compliance_and_an_unwritable_audit_log_is_down(self):
        shutil.rmtree(self.cfg["attest_dir"])
        h = dp.health(self.cfg, audit_writable=False)
        self.assertEqual(h["compliance"]["status"], "unknown")
        self.assertEqual(h["status"], "down")

    def test_the_answer_fits_trinitys_health_model(self):
        h = dp.health(self.cfg)
        self.assertIn(h["status"], ("ok", "degraded", "down"))
        self.assertLessEqual(len(h["checks"]), 20)
        for c in h["checks"]:
            self.assertIn(c["status"], ("ok", "degraded", "down"))
            self.assertLessEqual(len(c["name"]), 60)
            self.assertLessEqual(len(c["message"]), 300)
        self.assertLessEqual(len(h["message"]), 300)


class AgentStartPolicy(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.cfg = make_fixture(self.root)
        self.cfg["image_profiles"] = self.root + "/etc/agent-image/profiles.json"
        self.cfg["image_record"] = self.root + "/etc/agent-image/build-record.json"

    def tearDown(self):
        shutil.rmtree(self.root)

    def subject(self, image):
        return {"agent_name": "ops-bot", "image": image, "container_exists": image is not None, "owner": "admin"}

    def test_no_profiles_on_this_host_is_an_annotated_allow(self):
        out = dp.decide_agent_start(self.cfg, self.subject("anything:1"))
        self.assertEqual(out["decision"], "annotate")
        self.assertEqual(out["annotations"]["determinity.image"], "unchecked")

    def test_an_image_on_profile_is_allowed_and_off_profile_is_denied(self):
        wjson(self.cfg["image_profiles"], {"allowed": [{"name": "hardened", "image": "trinity-agent-determinity:*"}]})
        self.assertEqual(dp.decide_agent_start(self.cfg, self.subject("trinity-agent-determinity:1.2"))["decision"], "allow")
        out = dp.decide_agent_start(self.cfg, self.subject("trinity-agent:latest"))
        self.assertEqual(out["decision"], "deny")
        self.assertIn("trinity-agent:latest", out["reason"])
        self.assertIn("hardened", out["reason"])
        self.assertLessEqual(len(out["reason"]), 300)

    def test_the_last_hardened_build_is_allowed_without_a_profiles_file(self):
        wjson(self.cfg["image_record"], {"tag": "registry.local/agent:2026-12-05", "image_id": "sha256:abc"})
        self.assertEqual(dp.decide_agent_start(self.cfg, self.subject("registry.local/agent:2026-12-05"))["decision"], "allow")
        self.assertEqual(dp.decide_agent_start(self.cfg, self.subject("registry.local/agent:old"))["decision"], "deny")

    def test_observe_mode_annotates_instead_of_denying(self):
        wjson(self.cfg["image_profiles"], {"mode": "observe", "allowed": [{"image": "good:*"}]})
        out = dp.decide_agent_start(self.cfg, self.subject("bad:1"))
        self.assertEqual(out["decision"], "annotate")
        self.assertEqual(out["annotations"]["determinity.image"], "off-profile")

    def test_an_unknown_image_is_annotated_not_denied(self):
        wjson(self.cfg["image_profiles"], {"allowed": [{"image": "good:*"}]})
        self.assertEqual(dp.decide_agent_start(self.cfg, self.subject(None))["decision"], "annotate")


class AgentPanel(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.cfg = make_fixture(self.root)

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_one_agents_probes_only(self):
        wjson(self.cfg["attest_dir"] + "/attest-20261206T100000Z.json", report("2026-12-06T10:00:00Z", "fail", 1))
        out = dp.panel_agent_attestation(self.cfg, "ops-bot")
        rows = block(out, "agent-probes")["payload"]["rows"]
        self.assertEqual([r[1] for r in rows], ["image-pin", "egress-deny"])  # failures first; host probes left out
        tiles = {t["label"]: t["value"] for t in block(out, "agent-kpi")["payload"]["tiles"]}
        self.assertEqual(tiles["Failures"], "1")

    def test_an_agent_not_attested_says_so(self):
        out = dp.panel_agent_attestation(self.cfg, "someone-else")
        self.assertEqual(out["blocks"], [])
        self.assertIn("not in the latest attestation", out["summary"])


class FakeTrinity:
    """Trinity's add-on API, recording what the panel sends."""

    def __init__(self, status=200, answer=None):
        self.calls, self.status, self.answer = [], status, answer or {}
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                outer.calls.append({"path": self.path, "headers": dict(self.headers), "body": json.loads(self.rfile.read(n))})
                status = outer.status(self.path, outer.calls[-1]["body"]) if callable(outer.status) else outer.status
                data = json.dumps(outer.answer).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.srv = dp.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class TrinityCalls(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.cfg = make_fixture(self.root)

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_reports_are_published_once_per_report_with_the_derived_key(self):
        fake = FakeTrinity(answer={"id": "r1"})
        try:
            self.cfg["trinity_url"] = fake.url
            out = dp.publish_attestation(self.cfg, "test-token")
            self.assertEqual(out["published"], ["ops-bot"])
            call = fake.calls[0]
            self.assertEqual(call["path"], "/api/addon-api/v1/reports")
            self.assertEqual(call["headers"]["X-Trinity-Addon"], "determinity")
            self.assertEqual(call["headers"]["Authorization"],
                             "Bearer " + trinity_derive("test-token", "trinity-addon-inbound-v1"))
            self.assertNotIn("test-token", json.dumps(call))  # the shared token itself never travels
            body = call["body"]
            self.assertEqual((body["agent_name"], body["report_type"]), ("ops-bot", "attestation.summary"))
            self.assertEqual(body["payload"]["counts"], {"pass": 1, "fail": 0, "gap": 0, "skip": 0})
            self.assertEqual(dp.publish_attestation(self.cfg, "test-token")["published"], [])
            self.assertEqual(len(fake.calls), 1)
            wjson(self.cfg["attest_dir"] + "/attest-20261206T100000Z.json", report("2026-12-06T10:00:00Z", "fail", 1))
            dp.publish_attestation(self.cfg, "test-token")
            self.assertEqual(fake.calls[-1]["body"]["payload"]["result"], "fail")
            self.assertEqual(fake.calls[-1]["body"]["payload"]["failures"][0]["probe"], "image-pin")
        finally:
            fake.close()

    def test_a_failed_publish_is_retried_and_an_unknown_agent_is_not(self):
        fake = FakeTrinity(status=503)
        try:
            self.cfg["trinity_url"] = fake.url
            self.assertEqual(dp.publish_attestation(self.cfg, "test-token")["failed"], {"ops-bot": 503})
            fake.status = 404
            dp.publish_attestation(self.cfg, "test-token")
            dp.publish_attestation(self.cfg, "test-token")
            self.assertEqual(len(fake.calls), 2)
        finally:
            fake.close()

    def test_container_names_are_published_under_the_trinity_agent_name(self):
        # determinity-attest records agents by container name (agent-<name>); Trinity knows them as <name>
        rep = report("2026-12-06T11:00:00Z", "fail", 1)
        for p in rep["probes"]:
            if p["target"] == "ops-bot":
                p["target"] = "agent-ops-bot"
        rep["agents"][0]["name"] = "agent-ops-bot"
        wjson(self.cfg["attest_dir"] + "/attest-20261206T110000Z.json", rep)
        fake = FakeTrinity(answer={"id": "r1"})
        try:
            self.cfg["trinity_url"] = fake.url
            self.assertEqual(dp.publish_attestation(self.cfg, "test-token")["published"], ["ops-bot"])
            body = fake.calls[0]["body"]
            self.assertEqual(body["agent_name"], "ops-bot")
            self.assertEqual(body["payload"]["counts"], {"pass": 1, "fail": 1, "gap": 0, "skip": 0})
        finally:
            fake.close()

    def test_the_agent_panel_finds_an_agent_recorded_by_container_name(self):
        rep = report("2026-12-06T11:00:00Z", "fail", 1)
        for p in rep["probes"]:
            if p["target"] == "ops-bot":
                p["target"] = "agent-ops-bot"
        rep["agents"][0]["name"] = "agent-ops-bot"
        wjson(self.cfg["attest_dir"] + "/attest-20261206T110000Z.json", rep)
        out = dp.panel_agent_attestation(self.cfg, "ops-bot")
        self.assertIn("2 probe(s), 1 failing", out["summary"])

    def test_without_a_trinity_url_nothing_is_sent(self):
        self.assertIn("DP_TRINITY_URL", dp.publish_attestation(self.cfg, "test-token")["skipped"])

    def test_panic_asks_trinity_for_its_emergency_stop(self):
        fake = FakeTrinity(answer={"schedules_paused": 3, "agents_stopped": 2})
        try:
            self.cfg["trinity_url"] = fake.url
            panel = dp.Panel(self.cfg)
            if panel.audit is None:
                self.skipTest("lib/audit.py not importable here")
            out = panel.action("panic", "admin")
            self.assertTrue(os.path.exists(self.cfg["state"] + "/requests/panic.request"))
            self.assertEqual(fake.calls[0]["path"], "/api/addon-api/v1/emergency-stop")
            self.assertIn("admin", fake.calls[0]["body"]["reason"])
            self.assertIn("stopped 2 agent(s)", out["message"])
            ev = [json.loads(l) for l in open(self.cfg["state"] + "/panel-audit.jsonl")]
            self.assertEqual([e["action"] for e in ev][-2:], ["action:panic", "trinity:emergency-stop"])
        finally:
            fake.close()

    def test_panic_still_requests_the_host_stop_when_trinity_is_unreachable(self):
        self.cfg["trinity_url"] = "http://127.0.0.1:9"
        panel = dp.Panel(self.cfg)
        if panel.audit is None:
            self.skipTest("lib/audit.py not importable here")
        out = panel.action("panic", "admin")
        self.assertTrue(out["ok"])
        self.assertIn("did not answer", out["message"])
        self.assertTrue(os.path.exists(self.cfg["state"] + "/requests/panic.request"))


class FrameworkHttp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp()
        cls.cfg = make_fixture(cls.root)
        cls.cfg["image_profiles"] = cls.root + "/etc/agent-image/profiles.json"
        cls.cfg["image_record"] = cls.root + "/none.json"
        wjson(cls.cfg["image_profiles"], {"allowed": [{"name": "hardened", "image": "good:*"}]})
        cls.panel = dp.Panel(cls.cfg)
        cls.srv = dp.ThreadingHTTPServer(("127.0.0.1", 0), dp.make_handler(cls.panel))
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]
        dp.sys.stdout = open(os.devnull, "w")
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        dp.sys.stdout = sys.__stdout__
        shutil.rmtree(cls.root)

    def call(self, method, path, body=None, raw=None, headers=None, token="test-token"):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def event(self, delivery="d-1", ts=None, token="test-token", sign_with="test-token"):
        env = {"version": 1, "id": delivery, "type": "audit.recorded", "occurred_at": "2026-12-05T10:00:00Z",
               "data": {"event_type": "agent_lifecycle", "event_action": "start", "actor_type": "user",
                        "actor_id": "7", "target_type": "agent", "target_id": "ops-bot"}}
        raw = json.dumps(env, separators=(",", ":"), sort_keys=True).encode()
        ts = int(time.time()) if ts is None else ts
        return self.call("POST", "/events", raw=raw, token=token, headers={
            "X-Trinity-Event": "audit.recorded", "X-Trinity-Delivery": delivery,
            "X-Trinity-Timestamp": str(ts), "X-Trinity-Signature": trinity_sign(sign_with, ts, raw)})

    def test_health_needs_the_token(self):
        self.assertEqual(self.call("GET", "/health", token=None)[0], 401)
        status, out = self.call("GET", "/health")
        self.assertEqual(status, 200)
        self.assertIn(out["status"], ("ok", "degraded", "down"))

    def test_a_signed_event_is_kept_in_the_audit_chain_once(self):
        if self.panel.audit is None:
            self.skipTest("lib/audit.py not importable here")
        self.assertEqual(self.event("d-keep"), (200, {"ok": True, "duplicate": False}))
        self.assertEqual(self.event("d-keep"), (200, {"ok": True, "duplicate": True}))
        ev = [json.loads(l) for l in open(self.cfg["state"] + "/panel-audit.jsonl")]
        kept = [e for e in ev if e["action"] == "trinity:audit.recorded:agent_lifecycle/start"]
        self.assertEqual(len(kept), 1)
        self.assertEqual((kept[0]["actor"], kept[0]["agent"]), ("trinity:user:7", "ops-bot"))
        self.assertTrue(kept[0].get("params_sha256"))

    def test_bad_signature_stale_timestamp_and_no_token_are_refused(self):
        self.assertEqual(self.event("d-bad", sign_with="other-token")[0], 401)
        self.assertEqual(self.event("d-old", ts=int(time.time()) - 3600)[0], 401)
        self.assertEqual(self.event("d-none", token=None)[0], 401)

    def test_agent_start_hook_answers_a_decision(self):
        req = {"version": 1, "site": "agent.start", "request_id": "r1",
               "subject": {"agent_name": "ops-bot", "image": "bad:1", "container_exists": True, "owner": "admin"}}
        status, out = self.call("POST", "/hooks/agent-start", body=req)
        self.assertEqual((status, out["decision"]), (200, "deny"))
        req["subject"]["image"] = "good:2"
        self.assertEqual(self.call("POST", "/hooks/agent-start", body=req)[1]["decision"], "allow")
        self.assertEqual(self.call("POST", "/hooks/agent-start", body=req, token=None)[0], 401)

    def test_agent_panel_needs_the_agent_header(self):
        self.assertEqual(self.call("GET", "/agent-panels/attestation")[0], 422)
        status, out = self.call("GET", "/agent-panels/attestation", headers={"X-Trinity-Agent": "ops-bot"})
        self.assertEqual(status, 200)
        self.assertEqual(block(out, "agent-probes")["payload"]["rows"][0][1], "egress-deny")
        self.assertEqual(self.call("GET", "/agent-panels/nope", headers={"X-Trinity-Agent": "ops-bot"})[0], 404)


# ---- rootless profile -----------------------------------------------------------------------------------------
import grp  # noqa: E402

MY_GROUP = grp.getgrgid(os.getgid()).gr_name


class FakeCron:
    """Stands in for crontab -l / crontab -: keeps the table in memory."""

    def __init__(self, text=""):
        self.text = text
        self.writes = 0

    def read(self):
        return self.text

    def write(self, text):
        self.text = text
        self.writes += 1


class RootlessBase(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.base = os.path.join(self.root, "panel-home")
        self.attest_dir = os.path.join(self.root, "attest")
        os.makedirs(self.attest_dir)
        self.cron = FakeCron("30 6 * * * $HOME/bin/backup.sh\n45 5 * * * $HOME/bin/attest-nightly.sh\n")
        self.calls, self.spawned = [], []

    def tearDown(self):
        shutil.rmtree(self.root)

    def applier(self, dry_run=False, **kw):
        a = apply_mod.argparse.Namespace(root="/", dry_run=dry_run, trinity_url="http://127.0.0.1:9", trinity_token_file=None,
                                         rootless=True, base=self.base, **kw)
        ap = apply_mod.Applier(a)
        ap.run_cmd = lambda argv, timeout=120: (self.calls.append(argv) or (True, "ok"))
        ap.crontab_read = self.cron.read
        ap.crontab_write = self.cron.write
        ap.spawn = lambda argv, log: self.spawned.append(argv) or (True, "started")
        return ap

    def init(self, attest_cmd="/home/u/bin/attest-nightly.sh --quiet", **kw):
        return self.applier().init_rootless(os.path.join(HERE, "addon-manifest.json"), attest_cmd=attest_cmd,
                                            reader_group=MY_GROUP, trinity_token_file="/home/u/.config/determinity/tok", **kw)

    def request(self, name, values=None):
        st = os.path.join(self.base, "state")
        if values is not None:
            wjson(st + "/desired.json", {"values": values, "saved_at": "2026-12-05T10:00:00.000Z"})
        wjson(st + "/requests/%s.request" % name, {"actor": "admin"})

    def mode(self, *parts):
        return oct(os.stat(os.path.join(self.base, *parts)).st_mode & 0o777)


class RootlessInit(RootlessBase):
    def test_layout_and_modes(self):
        steps = self.init()
        self.assertEqual(self.mode(), "0o700")
        self.assertEqual(self.mode("state"), "0o700")
        self.assertEqual(self.mode("state", "requests"), "0o700")
        self.assertEqual(self.mode("token"), "0o600")
        self.assertEqual(self.mode("addons.d"), "0o750")
        self.assertEqual(self.mode("addons.d", "determinity.token"), "0o640")
        self.assertEqual(self.mode("addons.d", "determinity.json"), "0o640")
        tok = open(os.path.join(self.base, "token")).read().strip()
        self.assertGreaterEqual(len(tok), 32)
        self.assertEqual(open(os.path.join(self.base, "addons.d", "determinity.token")).read().strip(), tok)
        gid = grp.getgrnam(MY_GROUP).gr_gid
        self.assertEqual(os.stat(os.path.join(self.base, "addons.d", "determinity.token")).st_gid, gid)
        self.assertFalse(any(tok in s for s in steps), "the token is never printed")
        prof = json.load(open(os.path.join(self.base, "state", "profile.json")))
        self.assertEqual(prof["profile"], "rootless")
        self.assertEqual(prof["attest_cmd"], ["/home/u/bin/attest-nightly.sh", "--quiet"])
        self.assertEqual(set(prof["unavailable"]), {"gateway_writes", "egress_mode", "panic", "panic-undo"})

    def test_second_init_keeps_the_token(self):
        self.init()
        tok = open(os.path.join(self.base, "token")).read()
        self.init()
        self.assertEqual(open(os.path.join(self.base, "token")).read(), tok)

    def test_cron_block_runs_the_applier_and_keeps_other_lines(self):
        self.init()
        text = self.cron.text
        self.assertIn("30 6 * * * $HOME/bin/backup.sh", text)
        self.assertIn("45 5 * * * $HOME/bin/attest-nightly.sh", text)
        self.assertEqual(text.count(apply_mod.CRON_BEGIN), 1)
        line = next(l for l in text.splitlines() if l.endswith("# determinity-panel:apply"))
        self.assertTrue(line.startswith("* * * * * "))
        self.assertIn("--rootless", line)
        self.assertIn(self.base, line)
        self.init()  # idempotent
        self.assertEqual(self.cron.text.count(apply_mod.CRON_BEGIN), 1)
        self.assertNotIn("determinity-panel:attest", self.cron.text, "init never schedules attestation by itself")

    def test_no_cron_leaves_the_crontab_alone(self):
        self.init(cron=False)
        self.assertEqual(self.cron.writes, 0)

    def test_unknown_reader_group_fails_before_writing(self):
        with self.assertRaises(SystemExit):
            self.applier().init_rootless(os.path.join(HERE, "addon-manifest.json"), attest_cmd=None,
                                         reader_group="no-such-group-xyz", trinity_token_file=None)
        self.assertFalse(os.path.exists(self.base))


class RootlessManifest(RootlessBase):
    def test_root_only_settings_read_only_and_panic_absent(self):
        base = json.load(open(os.path.join(HERE, "addon-manifest.json")))
        m = apply_mod.rootless_manifest(base, attest_available=True)
        props = m["settings"]["schema"]["properties"]
        for k in ("gateway_writes", "egress_mode"):
            self.assertTrue(props[k]["readOnly"], k)
            self.assertIn("root", props[k]["description"].lower())
            self.assertLessEqual(len(props[k]["description"]), 300)
        self.assertFalse(props["attest_every_minutes"].get("readOnly", False))
        self.assertFalse(props["nav_subtitle"].get("readOnly", False))
        self.assertEqual([a["id"] for a in m["actions"]], ["attest-now"])
        self.assertIn("rootless", m["description"])
        self.assertLessEqual(len(m["description"]), 300)
        self.assertEqual(base["actions"][1]["id"], "panic", "the packaged manifest is not changed")

    def test_without_an_attest_command_attest_now_is_absent(self):
        base = json.load(open(os.path.join(HERE, "addon-manifest.json")))
        self.assertEqual(apply_mod.rootless_manifest(base, attest_available=False)["actions"], [])

    def test_rootless_manifest_written_by_init_keeps_the_service_contract(self):
        self.init()
        m = json.load(open(os.path.join(self.base, "addons.d", "determinity.json")))
        self.assertEqual({p["id"] for p in m["panels"]}, set(dp.PANELS))
        self.assertEqual(set(m["settings"]["schema"]["properties"]) - {"host"}, set(dp.SCHEMA))


class RootlessApply(RootlessBase):
    def setUp(self):
        super().setUp()
        self.init()
        self.cron.writes = 0

    def applied(self):
        return json.load(open(os.path.join(self.base, "state", "applied.json")))

    def test_attest_interval_goes_to_the_user_crontab(self):
        self.cron.text = "30 6 * * * $HOME/bin/backup.sh\n" + "\n".join(
            l for l in self.cron.text.splitlines() if "attest-nightly" not in l) + "\n"
        for minutes, sched in ((30, "7-59/30 * * * *"), (15, "7-59/15 * * * *"), (120, "7 */2 * * *"), (1440, "7 0 * * *")):
            self.request("apply", {"attest_every_minutes": minutes})
            out = self.applier().process()
            self.assertTrue(out[0]["ok"], out)
            line = next(l for l in self.cron.text.splitlines() if l.endswith("# determinity-panel:attest"))
            self.assertTrue(line.startswith(sched + " /home/u/bin/attest-nightly.sh --quiet"), line)
            self.assertEqual(self.cron.text.count("determinity-panel:attest"), 1)
        self.assertIn("30 6 * * * $HOME/bin/backup.sh", self.cron.text, "unmanaged entries stay")
        self.assertEqual(self.applied()["values"]["attest_every_minutes"], 1440)

    def test_interval_cron_cannot_express_is_refused(self):
        self.request("apply", {"attest_every_minutes": 45})
        out = self.applier().process()
        self.assertFalse(out[0]["ok"])
        self.assertIn("cron", out[0]["detail"])
        self.assertEqual(self.cron.writes, 0)

    def test_root_only_settings_are_refused_and_named(self):
        self.request("apply", {"gateway_writes": "off", "egress_mode": "observe", "nav_subtitle": "x"})
        out = self.applier().process()
        by = {o["action"]: o for o in out}
        for k in ("gateway_writes", "egress_mode"):
            self.assertFalse(by["apply " + k]["ok"])
            self.assertIn("unavailable in the rootless profile", by["apply " + k]["detail"])
            self.assertIn("root", by["apply " + k]["detail"])
        res = self.applied()["results"]
        self.assertFalse(res["gateway_writes"]["ok"])
        self.assertNotIn("gateway_writes", self.applied()["values"])
        self.assertEqual(self.calls, [], "no host command runs for a refused setting")

    def test_panic_is_refused_and_audited(self):
        self.request("panic")
        self.request("panic-undo")
        out = self.applier().process()
        self.assertEqual([o["ok"] for o in out], [False, False])
        self.assertEqual(self.calls + self.spawned, [])
        ev = [json.loads(l) for l in open(os.path.join(self.base, "apply-audit.jsonl"))]
        self.assertEqual([e["decision"] for e in ev], ["error", "error"])
        self.assertFalse(os.listdir(os.path.join(self.base, "state", "requests")))

    def test_attest_now_runs_the_configured_command_in_the_background(self):
        self.request("attest")
        out = self.applier().process()
        self.assertTrue(out[0]["ok"])
        self.assertEqual(self.spawned, [["/home/u/bin/attest-nightly.sh", "--quiet"]])

    def test_attest_now_without_a_command_is_refused(self):
        prof = os.path.join(self.base, "state", "profile.json")
        p = json.load(open(prof))
        p["attest_cmd"] = None
        wjson(prof, p)
        self.request("attest")
        out = self.applier().process()
        self.assertFalse(out[0]["ok"])
        self.assertEqual(self.spawned, [])

    def test_idle_cron_run_prints_nothing(self):
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = apply_mod.main(["--rootless", "--base", self.base])
        self.assertEqual((rc, buf.getvalue()), (0, ""))

    def test_missing_profile_refuses_to_run(self):
        os.remove(os.path.join(self.base, "state", "profile.json"))
        self.request("apply", {"nav_subtitle": "x"})
        with self.assertRaises(SystemExit):
            self.applier().process()


class RootlessPanel(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.cfg = make_fixture(self.root)
        self.cfg["profile"] = "rootless"
        wjson(self.cfg["state"] + "/profile.json", {"profile": "rootless", "attest_cmd": ["attest"],
                                                     "unavailable": dict(dp.ROOTLESS_UNAVAILABLE)})
        self.panel = dp.Panel(self.cfg)

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_root_only_settings_refused_with_the_reason(self):
        for k, v in (("gateway_writes", "off"), ("egress_mode", "enforce")):
            with self.assertRaises(dp.Unavailable) as cm:
                self.panel.put_settings({k: v}, "admin")
            self.assertIn("root", str(cm.exception))
        self.assertFalse(os.path.exists(self.cfg["state"] + "/requests/apply.request"))

    def test_attest_interval_must_fit_cron(self):
        with self.assertRaises(dp.Invalid):
            self.panel.put_settings({"attest_every_minutes": 45}, "admin")
        self.panel.put_settings({"attest_every_minutes": 60, "nav_subtitle": "with Determinity"}, "admin")
        self.assertTrue(os.path.exists(self.cfg["state"] + "/requests/apply.request"))

    def test_panic_refused_attest_now_allowed(self):
        for a in ("panic", "panic-undo"):
            with self.assertRaises(dp.Unavailable):
                self.panel.action(a, "admin")
        self.assertFalse(os.path.exists(self.cfg["state"] + "/requests/panic.request"))
        self.assertTrue(self.panel.action("attest-now", "admin")["ok"])

    def test_env_alone_is_enough_and_fails_closed(self):
        os.remove(self.cfg["state"] + "/profile.json")
        prof = dp.profile(self.cfg)
        self.assertEqual(prof["name"], "rootless")
        self.assertIn("panic", prof["unavailable"])
        self.assertIn("attest-now", prof["unavailable"], "no profile file: no attest command known")

    def test_profile_file_alone_is_enough(self):
        self.cfg["profile"] = ""
        self.assertEqual(dp.profile(self.cfg)["name"], "rootless")

    def test_profile_file_cannot_drop_a_root_only_item(self):
        wjson(self.cfg["state"] + "/profile.json", {"profile": "rootless", "attest_cmd": ["a"], "unavailable": {}})
        self.assertIn("panic", dp.profile(self.cfg)["unavailable"])

    def test_overview_names_what_is_unavailable_and_why(self):
        out = dp.panel_overview(self.cfg)
        rows = block(out, "unavailable")["payload"]["rows"]
        names = {r[0] for r in rows}
        self.assertTrue({"Panic", "Lift panic", "Gateway write actions", "Egress mode"} <= names, names)
        self.assertTrue(all("root" in r[1].lower() for r in rows))
        tiles = {t["label"]: t for t in block(out, "status")["payload"]["tiles"]}
        self.assertEqual(tiles["Panic"]["value"], "unavailable")

    def test_absent_egress_config_reads_not_installed(self):
        os.remove(self.cfg["egress_config"])
        tiles = {t["label"]: t for t in block(dp.panel_overview(self.cfg), "status")["payload"]["tiles"]}
        self.assertEqual(tiles["Egress"]["value"], "not installed")
        self.assertEqual(block(dp.panel_egress(self.cfg), "mode")["payload"]["tiles"][0]["value"], "not installed")

    def test_settings_note_says_rootless(self):
        self.assertIn("rootless", dp.current_settings(self.cfg)["note"].lower())

    def test_root_profile_unchanged(self):
        self.cfg["profile"] = ""
        os.remove(self.cfg["state"] + "/profile.json")
        self.assertEqual(dp.profile(self.cfg), {"name": "root", "unavailable": {}})
        self.assertNotIn("unavailable", [b["id"] for b in dp.panel_overview(self.cfg)["blocks"]])

    def test_absent_control_directory_reads_not_installed(self):
        shutil.rmtree(self.cfg["etc"])
        out = dp.panel_overview(self.cfg)
        tiles = {t["label"]: t for t in block(out, "status")["payload"]["tiles"]}
        self.assertEqual(tiles["Gateway writes"]["value"], "not installed")
        self.assertEqual({r[1] for r in block(out, "kill")["payload"]["rows"]}, {"not installed"})


# ---- gaps, not-installed settings and the real rootless schedule ------------------------------------------------
def gap_report(ts="2026-12-07T10:00:00Z"):
    probes = [{"id": "agent.uid", "control": "C1", "target": "agent-ops-bot", "status": "pass", "evidence": "uid 1000", "ms": 1},
              {"id": "agent.credentials", "control": "C3", "target": "agent-ops-bot", "status": "fail", "evidence": "1 credential", "ms": 1},
              {"id": "agent.gateway", "control": "C3", "target": "agent-ops-bot", "status": "gap",
               "evidence": "not installed on this host: no gateway here. Probe: unreachable", "ms": 1},
              {"id": "agent.model-gateway-model", "control": "C26", "target": "agent-ops-bot", "status": "skip", "evidence": "off", "ms": 1}]
    return {"schema": "determinity-attest/1", "generated_at": ts, "host": "agent-host", "result": "fail", "versions": {},
            "agents": [{"name": "agent-ops-bot", "image": "trinity-agent:1.2"}],
            "counts": {"pass": 1, "fail": 1, "gap": 1, "skip": 1}, "probes": probes,
            "gaps": [{"component": "gateway", "what": "credential gateway (layer/gateway)", "reason": "no gateway here",
                      "needs": "run layer/gateway as a container", "root": "no", "controls": ["C3"],
                      "probes": ["agent.gateway"], "targets": 1}]}


class GapStatus(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.cfg = make_fixture(self.root)
        wjson(self.cfg["attest_dir"] + "/attest-20261207T100000Z.json", gap_report())

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_overview_counts_gaps_apart(self):
        tile = {t["label"]: t for t in block(dp.panel_overview(self.cfg), "status")["payload"]["tiles"]}["Attestation"]
        self.assertEqual(tile["hint"], "1 pass, 1 fail, 1 gap, 1 skip")
        self.assertEqual(tile["status"], "bad")

    def test_attestation_orders_failures_then_gaps_and_lists_what_is_not_installed(self):
        out = dp.panel_attestation(self.cfg)
        statuses = [r[3] for r in block(out, "probes")["payload"]["rows"]]
        self.assertEqual(statuses, ["FAIL", "GAP", "SKIP", "PASS"])
        self.assertIn("gap", [s["label"] for s in block(out, "trend")["payload"]["series"]])
        self.assertIn("1 gap", block(out, "history")["payload"]["events"][0]["detail"])
        rows = block(out, "gaps")["payload"]["rows"]
        self.assertEqual(rows[0][0], "gateway")
        self.assertIn("no gateway here", rows[0])
        self.assertIn("run layer/gateway as a container", rows[0])

    def test_agents_health_agent_panel_and_reports_count_gaps(self):
        row = block(dp.panel_agents(self.cfg), "agents")["payload"]["rows"][0]
        self.assertEqual(row[-1], "1 / 1 / 1 / 1")
        self.assertIn("gap", block(dp.panel_agents(self.cfg), "agents")["payload"]["columns"][-1])
        h = dp.health(self.cfg, now=dp.calendar.timegm(time.strptime("2026-12-07T10:05:00Z", "%Y-%m-%dT%H:%M:%SZ")))
        self.assertIn("1 gap", h["compliance"]["summary"])
        self.assertEqual(h["compliance"]["status"], "fail")
        rows = block(dp.panel_agent_attestation(self.cfg, "ops-bot"), "agent-probes")["payload"]["rows"]
        self.assertEqual([r[2] for r in rows], ["FAIL", "GAP", "SKIP", "PASS"])
        rep = dp.attestation_reports_for_trinity(gap_report())[0]
        self.assertEqual(rep["payload"]["counts"]["gap"], 1)
        self.assertEqual([f["status"] for f in rep["payload"]["failures"]], ["fail", "gap"])

    def test_only_gaps_is_not_a_pass_for_trinity(self):
        rep = gap_report()
        rep["probes"] = [p for p in rep["probes"] if p["status"] != "fail"]
        self.assertEqual(dp.attestation_reports_for_trinity(rep)[0]["payload"]["result"], "fail")


class NotInstalledSettings(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.cfg = make_fixture(self.root)

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_settings_say_not_installed_for_absent_components(self):
        shutil.rmtree(self.cfg["etc"])
        v = dp.current_settings(self.cfg)["values"]
        self.assertEqual(v["gateway_writes"], dp.NOT_INSTALLED)
        self.assertEqual(v["egress_mode"], dp.NOT_INSTALLED)

    def test_gateway_without_its_catalogue_is_not_installed_even_with_the_control_directory(self):
        os.remove(self.cfg["gateway_actions"])
        os.remove(self.cfg["gateway_acl"])
        self.assertEqual(dp.current_settings(self.cfg)["values"]["gateway_writes"], dp.NOT_INSTALLED)

    def test_installed_components_keep_their_live_values(self):
        v = dp.current_settings(self.cfg)["values"]
        self.assertEqual((v["gateway_writes"], v["egress_mode"]), ("on", "observe"))

    def test_not_installed_is_a_status_never_a_value_to_save(self):
        for k in ("gateway_writes", "egress_mode"):
            with self.assertRaises(dp.Invalid) as cm:
                dp.validate({k: dp.NOT_INSTALLED})
            self.assertIn("not installed", str(cm.exception))
        self.assertFalse(apply_mod.Applier.check_value("gateway_writes", dp.NOT_INSTALLED))

    def test_manifest_offers_the_status_for_display(self):
        props = json.load(open(os.path.join(HERE, "addon-manifest.json")))["settings"]["schema"]["properties"]
        for k in ("gateway_writes", "egress_mode"):
            self.assertIn(dp.NOT_INSTALLED, props[k]["enum"])
            self.assertIn("not installed", props[k]["description"])

    def test_overview_and_health_say_not_installed(self):
        shutil.rmtree(self.cfg["etc"])
        checks = {c["name"]: c for c in dp.health(self.cfg)["checks"]}
        self.assertEqual(checks["egress"]["message"], "not installed")
        self.assertEqual(checks["gateway"]["message"], "not installed")


class RootlessSchedule(RootlessBase):
    """The panel's "Attest every N minutes" is the schedule that runs, read back from the user's crontab."""

    def setUp(self):
        super().setUp()
        self.init(attest_cmd="/home/u/bin/attest-nightly.sh")
        self.cron.writes = 0
        self.home = mock.patch.dict(os.environ, {"HOME": "/home/u"})
        self.home.start()
        self.addCleanup(self.home.stop)

    def schedule(self):
        return json.load(open(os.path.join(self.base, "state", "schedule.json")))

    def test_every_run_records_the_real_schedule(self):
        self.applier().process()
        s = self.schedule()
        self.assertIsNone(s["managed"])
        self.assertEqual(s["unmanaged"], [{"schedule": "45 5 * * *", "minutes": 1440}])
        self.assertEqual(self.cron.writes, 0, "reading the schedule never writes the crontab")

    def test_the_schedule_file_is_only_rewritten_when_it_changes(self):
        self.applier().process()
        p = os.path.join(self.base, "state", "schedule.json")
        first = os.stat(p).st_mtime_ns
        self.applier().process()
        self.assertEqual(os.stat(p).st_mtime_ns, first)

    def test_an_interval_is_refused_while_an_unmanaged_line_runs_the_same_command(self):
        self.request("apply", {"attest_every_minutes": 60})
        out = self.applier().process()
        self.assertFalse(out[0]["ok"], out)
        self.assertIn("45 5 * * *", out[0]["detail"])
        self.assertIn("--adopt-attest-cron", out[0]["detail"])
        self.assertEqual(self.cron.writes, 0, "never a second schedule beside the first")

    def test_adopt_moves_the_unmanaged_line_into_the_managed_block_once(self):
        steps = self.init(attest_cmd="/home/u/bin/attest-nightly.sh", adopt_attest_cron=True)
        self.assertTrue(any("adopted" in s for s in steps), steps)
        text = self.cron.text
        self.assertNotIn("45 5 * * * $HOME/bin/attest-nightly.sh", text)
        self.assertIn("30 6 * * * $HOME/bin/backup.sh", text)
        lines = [l for l in text.splitlines() if "attest-nightly.sh" in l]
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith("7 0 * * * /home/u/bin/attest-nightly.sh"), lines[0])
        self.assertTrue(lines[0].endswith("# determinity-panel:attest"))
        applied = json.load(open(os.path.join(self.base, "state", "applied.json")))
        self.assertEqual(applied["values"]["attest_every_minutes"], 1440)
        writes = self.cron.writes
        self.init(attest_cmd="/home/u/bin/attest-nightly.sh", adopt_attest_cron=True)
        self.assertEqual(self.cron.text.count("attest-nightly.sh"), 1)
        self.assertEqual(self.cron.writes, writes, "a second adopt changes nothing")
        ev = [json.loads(l) for l in open(os.path.join(self.base, "apply-audit.jsonl"))]
        self.assertIn("adopt attestation cron", [e["action"] for e in ev])

    def test_after_adopting_the_setting_drives_the_one_schedule(self):
        self.init(attest_cmd="/home/u/bin/attest-nightly.sh", adopt_attest_cron=True)
        self.request("apply", {"attest_every_minutes": 60})
        out = self.applier().process()
        self.assertTrue(out[0]["ok"], out)
        lines = [l for l in self.cron.text.splitlines() if "attest-nightly.sh" in l]
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("7 * * * * "), lines[0])
        s = self.schedule()
        self.assertEqual((s["managed"]["minutes"], s["unmanaged"]), (60, []))

    def test_adopt_with_nothing_to_adopt_says_so(self):
        self.cron.text = "30 6 * * * $HOME/bin/backup.sh\n"
        steps = self.init(attest_cmd="/home/u/bin/attest-nightly.sh", adopt_attest_cron=True)
        self.assertTrue(any("nothing to adopt" in s for s in steps), steps)

    def test_minutes_of_common_schedules(self):
        for sched, want in (("45 5 * * *", 1440), ("7 * * * *", 60), ("7 */2 * * *", 120), ("*/15 * * * *", 15),
                            ("7-59/30 * * * *", 30), ("@daily", 1440), ("@hourly", 60), ("0 9 * * 1", None),
                            ("5,35 * * * *", None)):
            self.assertEqual(dp.cron_minutes(sched), want, sched)


class RootlessScheduleDisplay(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.cfg = make_fixture(self.root)
        self.cfg["profile"] = "rootless"
        wjson(self.cfg["state"] + "/profile.json", {"profile": "rootless", "attest_cmd": ["attest"],
                                                     "unavailable": dict(dp.ROOTLESS_UNAVAILABLE)})
        self.panel = dp.Panel(self.cfg)

    def tearDown(self):
        shutil.rmtree(self.root)

    def sched(self, managed=None, unmanaged=()):
        wjson(self.cfg["state"] + "/schedule.json", {"source": "user crontab", "read_at": "2026-12-07T10:00:00Z",
                                                      "managed": managed, "unmanaged": list(unmanaged)})

    def test_an_unmanaged_nightly_line_is_what_the_panel_shows(self):
        self.sched(unmanaged=[{"schedule": "45 5 * * *", "minutes": 1440}])
        out = dp.current_settings(self.cfg)
        self.assertEqual(out["values"]["attest_every_minutes"], 1440)
        self.assertIn("45 5 * * *", out["note"])
        self.assertIn("not this setting", out["note"])

    def test_saving_an_interval_is_refused_while_an_unmanaged_line_schedules_it(self):
        self.sched(unmanaged=[{"schedule": "45 5 * * *", "minutes": 1440}])
        with self.assertRaises(dp.Unavailable) as cm:
            self.panel.put_settings({"attest_every_minutes": 60}, "admin")
        self.assertIn("--adopt-attest-cron", str(cm.exception))
        self.assertFalse(os.path.exists(self.cfg["state"] + "/requests/apply.request"))

    def test_the_managed_entry_is_the_value(self):
        self.sched(managed={"schedule": "7 * * * *", "minutes": 60})
        wjson(self.cfg["state"] + "/applied.json", {"values": {"attest_every_minutes": 1440}, "applied_at": "2026-12-06T10:00:00.000Z"})
        out = dp.current_settings(self.cfg)
        self.assertEqual(out["values"]["attest_every_minutes"], 60)
        self.assertIn("7 * * * *", out["note"])

    def test_nothing_scheduled_says_so(self):
        self.sched()
        self.assertIn("not scheduled", dp.current_settings(self.cfg)["note"])

    def test_health_freshness_follows_the_real_schedule(self):
        self.sched(unmanaged=[{"schedule": "45 5 * * *", "minutes": 1440}])
        wjson(self.cfg["attest_dir"] + "/attest-20261207T054500Z.json", report("2026-12-07T05:45:00Z"))
        now = dp.calendar.timegm(time.strptime("2026-12-07T16:00:00Z", "%Y-%m-%dT%H:%M:%SZ"))
        checks = {c["name"]: c for c in dp.health(self.cfg, now=now)["checks"]}
        self.assertEqual(checks["attestation"]["status"], "ok", checks["attestation"])


class RootlessHttp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp()
        cls.cfg = make_fixture(cls.root)
        cls.cfg["profile"] = "rootless"
        cls.srv = dp.ThreadingHTTPServer(("127.0.0.1", 0), dp.make_handler(dp.Panel(cls.cfg)))
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]
        dp.sys.stdout = open(os.devnull, "w")
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        dp.sys.stdout = sys.__stdout__
        shutil.rmtree(cls.root)

    call = Http.call

    def test_unavailable_is_409_with_the_reason(self):
        status, body = self.call("PUT", "/settings", body={"values": {"gateway_writes": "off"}})
        self.assertEqual(status, 409)
        self.assertIn("rootless", body["error"])
        status, body = self.call("POST", "/actions/panic", body={})
        self.assertEqual(status, 409)
        self.assertEqual(self.call("GET", "/panels/overview")[0], 200)


class CronSchedule(unittest.TestCase):
    def test_mapping(self):
        self.assertEqual(dp.cron_schedule(20), "7-59/20 * * * *")
        self.assertEqual(dp.cron_schedule(60), "7 * * * *")
        self.assertEqual(dp.cron_schedule(360), "7 */6 * * *")
        for bad in (45, 90, 100, 300, 14, 1441):
            with self.assertRaises(ValueError):
                dp.cron_schedule(bad)


if __name__ == "__main__":
    unittest.main(verbosity=1)
