"""determinity-addon-check --live, with fake docker/systemctl/nft/determinity-firewall and a local gateway."""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

import fakes
import helpers as h


class LiveCheckTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="determinity-live-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.bin = fakes.make_bin(os.path.join(self.root, "_bin"))
        fakes.put_exec(self.root + "/usr/local/sbin/determinity-firewall", fakes.FIREWALL)
        self.log = os.path.join(self.root, "calls.log")
        self.gw = fakes.Http()
        self.addCleanup(self.gw.close)
        self.env = {"PATH": self.bin + ":/usr/bin:/bin", "FAKE_LOG": self.log, "FAKE_AGENTS": "agent-a agent-b",
                    "FAKE_TRIGGER": str(int(time.time()) - 120)}

    def check(self, *extra, **env):
        e = dict(self.env, **env)
        return h.run([sys.executable, "-I", h.CHECK, "--live", "--json", "--root", self.root,
                      "--gateway-url", self.gw.url + "/healthz", "--timers", "determinity-caretaker.timer,determinity-ops-desk.timer"]
                     + list(extra), env=e)

    def result(self, r):
        out = json.loads(r.stdout.strip().splitlines()[-1])
        return out, {c["name"]: c for c in out["checks"]}

    def calls(self):
        return h.slurp(self.log).splitlines() if os.path.exists(self.log) else []

    def test_all_pass(self):
        r = self.check()
        self.assertEqual(r.returncode, 0, r.stdout)
        out, c = self.result(r)
        self.assertEqual(out["result"], "pass")
        self.assertEqual({k: v["status"] for k, v in c.items()},
                         {"firewall": "pass", "gateway": "pass", "timers": "pass", "agent-sudo": "pass", "egress-canary": "pass"})
        self.assertIn("docker exec agent-a sudo -n true", self.calls())
        canary = [x for x in self.calls() if x.startswith("docker run")]
        self.assertEqual(len(canary), 2)
        self.assertIn("--network trinity-agent-network", canary[0])
        self.assertIn("--noproxy * ", canary[0])
        self.assertIn("-x http://172.28.0.1:3128", canary[1])

    def test_text_output(self):
        r = h.run([sys.executable, "-I", h.CHECK, "--live", "--root", self.root, "--gateway-url", self.gw.url + "/healthz",
                   "--skip", "timers"], env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("PASS firewall", r.stdout)
        self.assertIn("SKIP timers", r.stdout)
        self.assertIn("result: ok", r.stdout)

    def test_firewall_not_loaded(self):
        r = self.check(FAKE_FW_JSON='{"backend": "nft", "loaded": false, "panic": false}', FAKE_FW_RC="1")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.result(r)[1]["firewall"]["status"], "fail")

    def test_firewall_v1_fallback(self):
        r = self.check(FAKE_FW_JSON='{"backend": "nft", "loaded": false, "panic": false}', FAKE_FW_RC="1", FAKE_V1_RC="0")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("v1", self.result(r)[1]["firewall"]["detail"])

    def test_panic_layer_left_on_fails(self):
        r = self.check(FAKE_FW_JSON='{"backend": "nft", "loaded": true, "panic": true}')
        self.assertEqual(r.returncode, 1)
        self.assertIn("PANIC", self.result(r)[1]["firewall"]["detail"])

    def test_gateway_down(self):
        r = self.check("--gateway-url", "http://127.0.0.1:1/healthz")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.result(r)[1]["gateway"]["status"], "fail")

    def test_gateway_unhealthy(self):
        bad = fakes.Http(health=503)
        self.addCleanup(bad.close)
        r = self.check("--gateway-url", bad.url + "/healthz")
        self.assertEqual(self.result(r)[1]["gateway"]["status"], "fail")

    def test_stale_failed_and_never_run_timers(self):
        r = self.check(FAKE_TRIGGER=str(int(time.time()) - 3600))
        self.assertEqual(r.returncode, 1)
        self.assertIn("min ago (max 30)", self.result(r)[1]["timers"]["detail"])
        r = self.check(FAKE_RESULT="exit-code")
        self.assertIn("last run result exit-code", self.result(r)[1]["timers"]["detail"])
        r = self.check(FAKE_NEVER="determinity-ops-desk.timer")
        self.assertIn("never fired", self.result(r)[1]["timers"]["detail"])
        r = self.check("--timer-max-age", "120", FAKE_TRIGGER=str(int(time.time()) - 3600))
        self.assertEqual(self.result(r)[1]["timers"]["status"], "pass")

    def test_timers_default_from_record(self):
        rec = self.root + "/var/lib/determinity-addon/install-record.json"
        os.makedirs(os.path.dirname(rec))
        h.spit(rec, json.dumps({"entries": {}, "enabled": ["determinity-gateway.service", "determinity-capguard.timer"]}))
        r = h.run([sys.executable, "-I", h.CHECK, "--live", "--json", "--root", self.root, "--gateway-url", self.gw.url + "/healthz"],
                  env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("determinity-capguard.timer", self.result(r)[1]["timers"]["detail"])
        os.remove(rec)
        r = h.run([sys.executable, "-I", h.CHECK, "--live", "--json", "--root", self.root, "--gateway-url", self.gw.url + "/healthz"],
                  env=self.env)
        self.assertEqual(self.result(r)[1]["timers"]["status"], "skip")

    def test_agent_with_sudo_or_root_fails(self):
        r = self.check(FAKE_SUDO_AGENTS="agent-b")
        self.assertEqual(r.returncode, 1)
        self.assertIn("agent-b: passwordless sudo works", self.result(r)[1]["agent-sudo"]["detail"])
        r = self.check(FAKE_ROOT_AGENTS="agent-a")
        self.assertIn("agent-a: runs as root", self.result(r)[1]["agent-sudo"]["detail"])

    def test_no_agents_is_skip_docker_down_is_fail(self):
        r = self.check(FAKE_AGENTS="")
        self.assertEqual(self.result(r)[1]["agent-sudo"]["status"], "skip")
        r = self.check(FAKE_PS_RC="1")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.result(r)[1]["agent-sudo"]["status"], "fail")

    def test_open_egress_fails_the_canary(self):
        r = self.check(FAKE_CANARY_DIRECT_RC="0")
        self.assertEqual(r.returncode, 1)
        self.assertIn("direct: reached example.com", self.result(r)[1]["egress-canary"]["detail"])
        r = self.check(FAKE_CANARY_PROXY_RC="0")
        self.assertIn("via proxy: reached", self.result(r)[1]["egress-canary"]["detail"])

    def test_canary_that_cannot_run_is_not_a_pass(self):
        r = self.check(FAKE_CANARY_DIRECT_RC="125")
        self.assertEqual(r.returncode, 1)
        self.assertIn("canary did not run", self.result(r)[1]["egress-canary"]["detail"])

    def test_proxy_canary_can_be_skipped(self):
        r = self.check("--proxy-url", "")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(len([x for x in self.calls() if x.startswith("docker run")]), 1)

    def test_unknown_skip_is_usage_error(self):
        self.assertEqual(self.check("--skip", "nope").returncode, 2)

    def test_drift_mode_unchanged_without_live(self):
        r = h.run([sys.executable, "-I", h.CHECK, "--root", self.root, "--no-log"], env=self.env)
        self.assertEqual(r.returncode, 1)
        self.assertIn("no readable install record", r.stdout)


if __name__ == "__main__":
    unittest.main()
