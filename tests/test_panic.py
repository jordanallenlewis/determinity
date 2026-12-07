"""bin/determinity-panic with a fake determinity-firewall and a local Trinity stand-in."""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest

import fakes
import helpers as h

PANIC = os.path.join(h.REPO, "bin", "determinity-panic")
spec = importlib.util.spec_from_file_location("determinity_audit", os.path.join(h.REPO, "lib", "audit.py"))
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)
PIECES = ("gateway", "ghbroker", "review-signer", "merge-gate", "caretaker", "ops-desk", "capguard", "egress-proxy",
          "model-gateway")


class PanicTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="determinity-panic-")
        self.addCleanup(shutil.rmtree, self.root, True)
        fakes.put_exec(self.root + "/usr/local/sbin/determinity-firewall", fakes.FIREWALL)
        os.makedirs(self.root + "/etc/determinity/panic")
        h.spit(self.root + "/etc/determinity/panic/trinity-token", "ADMIN-KEY-PLACEHOLDER\n")
        self.log = os.path.join(self.root, "calls.log")
        self.trinity = fakes.Http()
        self.addCleanup(self.trinity.close)
        self.env = {"PATH": "/usr/bin:/bin", "FAKE_LOG": self.log}

    def panic(self, *extra, **env):
        return h.run([sys.executable, "-I", PANIC, "--root", self.root, "--trinity-url", self.trinity.url, "--json"] + list(extra),
                     env=dict(self.env, **env))

    def out(self, r):
        return json.loads(r.stdout.strip().splitlines()[-1])

    def disables(self):
        d = self.root + "/etc/determinity"
        return sorted(f for f in os.listdir(d) if f.endswith(".disable"))

    def calls(self):
        return h.slurp(self.log).splitlines() if os.path.exists(self.log) else []

    def test_panic_does_all_three(self):
        r = self.panic()
        self.assertEqual(r.returncode, 0, r.stdout)
        o = self.out(r)
        self.assertEqual([s["step"] for s in o["steps"]], ["disable", "firewall", "trinity"])
        self.assertTrue(all(s["ok"] for s in o["steps"]))
        self.assertEqual(self.disables(), sorted(p + ".disable" for p in PIECES))
        self.assertEqual(self.calls(), ["determinity-firewall panic --config %s/etc/determinity/firewall/egress.json" % self.root])
        (req,) = [x for x in self.trinity.requests if x[0] == "POST"]
        self.assertEqual(req[1], "/api/ops/emergency-stop")
        self.assertEqual(req[2]["Authorization"], "Bearer ADMIN-KEY-PLACEHOLDER")
        self.assertIn("2 agent(s) stopped", o["steps"][2]["detail"])
        st = json.loads(h.slurp(self.root + "/var/lib/determinity-addon/panic.json"))
        self.assertTrue(st["active"])
        self.assertEqual(len(st["created"]), len(PIECES))

    def test_every_step_is_audited(self):
        self.panic()
        p = self.root + "/var/lib/determinity-addon/panic-audit.jsonl"
        res = audit.verify([p])
        self.assertTrue(res["ok"], res)
        evs = [json.loads(x) for x in h.slurp(p).splitlines()]
        self.assertEqual([e["action"] for e in evs], ["panic disable", "panic firewall", "panic trinity"])
        self.assertNotIn("ADMIN-KEY", h.slurp(p))

    def test_undo_removes_only_what_it_created(self):
        h.spit(self.root + "/etc/determinity/merge-gate.disable", "set by an operator before\n")
        self.panic()
        r = self.panic("--undo")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(self.disables(), ["merge-gate.disable"])
        self.assertEqual(h.slurp(self.root + "/etc/determinity/merge-gate.disable"), "set by an operator before\n")
        self.assertIn("determinity-firewall unpanic --config %s/etc/determinity/firewall/egress.json" % self.root, self.calls())
        self.assertEqual(len([x for x in self.trinity.requests if x[0] == "POST"]), 1, "undo must not call Trinity")
        self.assertFalse(json.loads(h.slurp(self.root + "/var/lib/determinity-addon/panic.json"))["active"])

    def test_panic_twice_then_undo(self):
        self.panic()
        self.panic()
        self.panic("--undo")
        self.assertEqual(self.disables(), [])

    def test_trinity_refusal_is_a_failure_but_other_steps_still_run(self):
        bad = fakes.Http(stop_status=403, stop_body={"detail": "admin required"})
        self.addCleanup(bad.close)
        r = h.run([sys.executable, "-I", PANIC, "--root", self.root, "--trinity-url", bad.url, "--json"], env=self.env)
        self.assertEqual(r.returncode, 1, r.stdout)
        o = self.out(r)
        self.assertEqual([s["ok"] for s in o["steps"]], [True, True, False])
        self.assertIn("HTTP 403", o["steps"][2]["detail"])
        self.assertEqual(len(self.disables()), len(PIECES))

    def test_trinity_errors_in_body_are_a_failure(self):
        bad = fakes.Http(stop_body={"schedules_paused": 1, "agents_stopped": 0, "errors": ["Agent x: timeout"]})
        self.addCleanup(bad.close)
        r = h.run([sys.executable, "-I", PANIC, "--root", self.root, "--trinity-url", bad.url, "--json"], env=self.env)
        self.assertEqual(r.returncode, 1)

    def test_unreachable_trinity_and_missing_token(self):
        r = h.run([sys.executable, "-I", PANIC, "--root", self.root, "--trinity-url", "http://127.0.0.1:1", "--json"], env=self.env)
        self.assertEqual(r.returncode, 1)
        os.remove(self.root + "/etc/determinity/panic/trinity-token")
        r = self.panic()
        self.assertEqual(r.returncode, 1)
        self.assertIn("no Trinity admin token", self.out(r)["steps"][2]["detail"])

    def test_gateway_token_is_the_fallback(self):
        os.remove(self.root + "/etc/determinity/panic/trinity-token")
        os.makedirs(self.root + "/etc/determinity/gateway")
        h.spit(self.root + "/etc/determinity/gateway/trinity-token", "GW-KEY\n")
        self.assertEqual(self.panic().returncode, 0)
        self.assertEqual([x for x in self.trinity.requests if x[0] == "POST"][0][2]["Authorization"], "Bearer GW-KEY")

    def test_firewall_failure_or_absence(self):
        r = self.panic(FAKE_FW_RC="1")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(self.out(r)["steps"][1]["ok"])
        os.remove(self.root + "/usr/local/sbin/determinity-firewall")
        r = self.panic()
        self.assertIn("NOT blocked", self.out(r)["steps"][1]["detail"])

    def test_dry_run_changes_nothing(self):
        before = h.snapshot(self.root)
        r = self.panic("--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(self.calls(), ["determinity-firewall panic --config %s/etc/determinity/firewall/egress.json --dry-run" % self.root])
        os.remove(self.log)
        self.assertEqual(h.snapshot(self.root), before)
        self.assertEqual(self.trinity.requests, [])

    def test_skips_and_prefix(self):
        r = self.panic("--no-trinity", "--no-firewall")
        self.assertEqual(r.returncode, 0)
        self.assertEqual([s["step"] for s in self.out(r)["steps"]], ["disable"])
        self.panic("--undo")
        self.panic("--no-firewall", "--system-prefix", "team-a-")
        self.assertEqual([x for x in self.trinity.requests if x[0] == "POST"][0][1], "/api/ops/emergency-stop?system_prefix=team-a-")

    def test_usage(self):
        self.assertEqual(self.panic("--undo", "--no-trinity").returncode, 2)


if __name__ == "__main__":
    unittest.main()
