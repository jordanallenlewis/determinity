import json
import os
import sys
import shutil
import unittest

import helpers as h


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.root = h.make_root()
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_install_twice_second_run_is_all_same(self):
        r1 = h.install(self.root)
        self.assertEqual(r1.returncode, 0, r1.stdout)
        a1 = h.actions(r1.stdout)
        self.assertGreater(a1.get("new", 0), 10)
        self.assertNotIn("same", a1)
        snap = h.snapshot(self.root)
        r2 = h.install(self.root)
        self.assertEqual(r2.returncode, 0, r2.stdout)
        a2 = h.actions(r2.stdout)
        self.assertEqual(list(a2), ["same"], r2.stdout)
        self.assertEqual(a2["same"], a1["new"])
        self.assertEqual(h.snapshot(self.root), snap)

    def test_expected_paths_and_record(self):
        h.install(self.root)
        for p in ("usr/local/sbin/determinity-gateway", "etc/systemd/system/determinity-gateway.service",
                  "usr/local/sbin/determinity-trinity", "srv/trinity/docker-compose.determinity.yml",
                  "srv/trinity/patches/stuck-threshold.py", "etc/determinity/firewall/agents.nft",
                  "usr/local/sbin/determinity-addon-check", "etc/determinity/ops-desk/rules.json",
                  "usr/local/lib/determinity/audit.py", "usr/local/sbin/determinity-audit-verify",
                  "usr/local/sbin/determinity-firewall", "etc/determinity/firewall/egress.json",
                  "usr/local/sbin/determinity-egress-proxy", "etc/determinity/egress-proxy/config.json",
                  "usr/local/sbin/determinity-panic"):
            self.assertTrue(os.path.isfile(os.path.join(self.root, p)), p)
        rec = json.loads(h.slurp(self.root + "/var/lib/determinity-addon/install-record.json"))
        self.assertEqual(rec["entries"]["/usr/local/sbin/determinity-gateway"]["kind"], "new")
        self.assertEqual(len(rec["entries"]["/usr/local/sbin/determinity-gateway"]["sha256"]), 64)
        # the firewall is written to disk but nothing is loaded
        self.assertFalse(rec["firewall_loaded"])
        self.assertEqual(rec["enabled"], [])

    def test_dry_run_writes_nothing(self):
        before = h.snapshot(self.root)
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertGreater(h.actions(r.stdout).get("new", 0), 10)
        self.assertIn("dry run", r.stdout)
        self.assertEqual(h.snapshot(self.root), before)

    def test_dry_run_after_install_reports_same(self):
        h.install(self.root)
        r = h.install(self.root, "--dry-run")
        self.assertEqual(list(h.actions(r.stdout)), ["same"])

    def test_uninstall_restores_bytes_and_removes_new_paths(self):
        # a foreign file the add-on will replace, and a config seed it must not overwrite
        os.makedirs(self.root + "/usr/local/sbin")
        wrapper = self.root + "/usr/local/sbin/determinity-trinity"
        h.spit(wrapper, b"#!/bin/sh\necho mine\n\x00\xff", "wb")
        os.chmod(wrapper, 0o750)
        os.makedirs(self.root + "/etc/determinity/gateway")
        acl = self.root + "/etc/determinity/gateway/acl.json"
        h.spit(acl, '{"mine": []}\n', "w")
        stock_env = h.slurp(self.root + "/srv/trinity/.env", "rb")
        before = h.snapshot(self.root)
        r = h.install(self.root)
        self.assertEqual(r.returncode, 0, r.stdout)
        acts = h.actions(r.stdout)
        self.assertEqual(acts.get("replace"), 1, r.stdout)
        self.assertEqual(acts.get("keep"), 1, r.stdout)
        self.assertNotEqual(h.slurp(wrapper, "rb"), b"#!/bin/sh\necho mine\n\x00\xff")
        self.assertEqual(h.slurp(acl), '{"mine": []}\n')
        u = h.run(["bash", h.INSTALL, "--root", self.root, "--uninstall"])
        self.assertEqual(u.returncode, 0, u.stdout)
        self.assertEqual(h.slurp(wrapper, "rb"), b"#!/bin/sh\necho mine\n\x00\xff")
        self.assertEqual(os.stat(wrapper).st_mode & 0o7777, 0o750)
        self.assertEqual(h.slurp(acl), '{"mine": []}\n')
        self.assertEqual(h.slurp(self.root + "/srv/trinity/.env", "rb"), stock_env)
        self.assertEqual(h.snapshot(self.root), before)

    def test_uninstall_without_record_is_a_noop(self):
        before = h.snapshot(self.root)
        u = h.run(["bash", h.INSTALL, "--root", self.root, "--uninstall"])
        self.assertEqual(u.returncode, 0)
        self.assertEqual(h.snapshot(self.root), before)

    def test_unknown_version_refused_unreadable_warns(self):
        bad = h.make_root(tag="v0.9.0")
        self.addCleanup(shutil.rmtree, bad, True)
        r = h.install(bad)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertFalse(os.path.exists(bad + "/usr/local/sbin"))
        self.assertEqual(h.install(bad, "--force").returncode, 0)
        unread = h.make_root(tag=None)
        self.addCleanup(shutil.rmtree, unread, True)
        r = h.install(unread)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("warning: cannot read TRINITY_IMAGE_TAG", r.stdout)

    def test_not_a_stock_dir_is_refused(self):
        os.remove(self.root + "/srv/trinity/docker-compose.hosted.yml")
        r = h.install(self.root)
        self.assertEqual(r.returncode, 2)
        self.assertIn("not a stock Trinity directory", r.stdout)

    def test_components_subset(self):
        r = h.install(self.root, "--components", "gateway")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertTrue(os.path.isfile(self.root + "/usr/local/sbin/determinity-gateway"))
        self.assertFalse(os.path.exists(self.root + "/srv/trinity/docker-compose.determinity.yml"))
        self.assertEqual(h.install(self.root, "--components", "nope").returncode, 2)

    def test_panel_is_opt_in(self):
        h.install(self.root)
        self.assertFalse(os.path.exists(self.root + "/usr/local/sbin/determinity-panel-apply"))
        r = h.install(self.root, "--components", "panel")
        self.assertEqual(r.returncode, 0, r.stdout)
        for p in ("/usr/local/sbin/determinity-panel-apply", "/etc/systemd/system/determinity-panel-apply.path",
                  "/usr/local/lib/determinity/panel/addon-manifest.json",
                  "/usr/local/lib/determinity/panel/docker-compose.determinity-panel.yml"):
            self.assertTrue(os.path.isfile(self.root + p), p)

    def test_installed_gateway_finds_its_policy_modules(self):
        r = h.install(self.root, "--components", "gateway")
        self.assertEqual(r.returncode, 0, r.stdout)
        lib = self.root + "/usr/local/lib/determinity"
        for mod in ("gw_exec.py", "gw_sql.py", "actions.schema.json", "gw"):
            self.assertTrue(os.path.isfile(lib + "/gateway/" + mod), mod)
        out = h.run([sys.executable, "-I", self.root + "/usr/local/sbin/determinity-gateway", "--hash", "a.b", "{}"],
                    env=dict(os.environ, DETERMINITY_LIB=lib))
        self.assertEqual(out.returncode, 0, out.stdout)
        self.assertRegex(out.stdout.strip(), "^[0-9a-f]{64}$")

    def test_upgrade_replaces_our_own_file(self):
        h.install(self.root)
        gw = self.root + "/usr/local/sbin/determinity-gateway"
        h.spit(gw, "# local edit\n", "a")
        r = h.install(self.root)
        self.assertEqual(h.actions(r.stdout).get("replace"), 1, r.stdout)
        rec = json.loads(h.slurp(self.root + "/var/lib/determinity-addon/install-record.json"))
        self.assertEqual(rec["entries"]["/usr/local/sbin/determinity-gateway"]["kind"], "new")
        u = h.run(["bash", h.INSTALL, "--root", self.root, "--uninstall"])
        self.assertFalse(os.path.exists(gw), u.stdout)


if __name__ == "__main__":
    unittest.main()
