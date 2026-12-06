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
        self.assertEqual(rows, [["ops-bot", "trinity-agent:1.2", "python,kubectl", "1 / 0 / 0"]])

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
        self.assertEqual(m["manifest_version"], 1)
        self.assertEqual({p["id"] for p in m["panels"]}, set(dp.PANELS))
        props = m["settings"]["schema"]["properties"]
        self.assertEqual(set(props) - {"host"}, set(dp.SCHEMA))
        for k, rule in dp.SCHEMA.items():
            for key in ("enum", "minimum", "maximum", "maxLength"):
                self.assertEqual(props[k].get(key), rule.get(key), (k, key))
        for a in m["actions"]:
            self.assertEqual(a["path"], "/actions/" + a["id"])
            if a.get("danger"):
                self.assertTrue(a["confirm_text"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
