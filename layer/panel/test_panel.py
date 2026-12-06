#!/usr/bin/env python3
"""Tests for determinity-panel and determinity-panel-apply. Standard library only; run from this folder."""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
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

    def test_init_creates_token_and_trinity_copy(self):
        manifest = os.path.join(HERE, "addon-manifest.json")
        steps = self.applier().init("/etc/trinity/addons.d", manifest)
        tok = open(self.root + apply_mod.TOKEN).read().strip()
        self.assertGreaterEqual(len(tok), 32)
        self.assertEqual(open(self.root + "/etc/trinity/addons.d/determinity.token").read().strip(), tok)
        self.assertEqual(oct(os.stat(self.root + apply_mod.TOKEN).st_mode & 0o777), "0o600")
        self.assertTrue(os.path.exists(self.root + "/etc/trinity/addons.d/determinity.json"))
        self.applier().init("/etc/trinity/addons.d", manifest)  # a second run keeps the token
        self.assertEqual(open(self.root + apply_mod.TOKEN).read().strip(), tok)
        self.assertTrue(any("token created" in s for s in steps))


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
        for minutes, sched in ((30, "7-59/30 * * * *"), (15, "7-59/15 * * * *"), (120, "7 */2 * * *"), (1440, "7 0 * * *")):
            self.request("apply", {"attest_every_minutes": minutes})
            out = self.applier().process()
            self.assertTrue(out[0]["ok"], out)
            line = next(l for l in self.cron.text.splitlines() if l.endswith("# determinity-panel:attest"))
            self.assertTrue(line.startswith(sched + " /home/u/bin/attest-nightly.sh --quiet"), line)
            self.assertEqual(self.cron.text.count("determinity-panel:attest"), 1)
        self.assertIn("45 5 * * * $HOME/bin/attest-nightly.sh", self.cron.text, "unmanaged entries stay")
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
