import json
import os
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
                  "usr/local/sbin/determinity-addon-check", "etc/determinity/ops-desk/rules.json"):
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
        # everything is back except the comments-only agents.nft (M4) and the folders that hold it
        after = h.snapshot(self.root)
        left = {"etc/determinity/firewall", "etc/determinity/firewall/agents.nft"}  # /etc/determinity was there
        self.assertEqual({k: v for k, v in after.items() if k not in left}, before)
        self.assertEqual(set(after) - set(before), left)
        self.assertIn("next: recreate the backend without the add-on's override: cd /srv/trinity && docker compose "
                      "-p trinity -f docker-compose.hosted.yml up -d --force-recreate backend", u.stdout)

    def test_uninstall_leaves_a_loadable_firewall_file(self):
        self.assertEqual(h.install(self.root).returncode, 0)
        nft = self.root + "/etc/determinity/firewall/agents.nft"
        u = h.run(["bash", h.INSTALL, "--root", self.root, "--uninstall"])
        self.assertEqual(u.returncode, 0, u.stdout)
        text = h.slurp(nft)
        # the documented empty form: comments only, so `include` of it loads and defines nothing
        self.assertTrue(text.strip(), text)
        self.assertTrue(all(ln.startswith("#") for ln in text.splitlines()), text)
        self.assertIn('next: if /etc/nftables.conf has the line include "/etc/determinity/firewall/agents.nft", '
                      'delete that line, then delete the file', u.stdout)
        # a later install seeds the real file again
        self.assertEqual(h.install(self.root).returncode, 0)
        self.assertEqual(h.slurp(nft), h.slurp(os.path.join(h.REPO, "layer", "firewall", "agents.nft.example")))

    def test_uninstall_keeps_an_edited_config_as_bak(self):
        self.assertEqual(h.install(self.root).returncode, 0)
        cfg = self.root + "/etc/determinity/gateway/actions.json"
        nft = self.root + "/etc/determinity/firewall/agents.nft"
        h.spit(cfg, '{"edited": true}\n')
        h.spit(nft, "# edited\n")
        clean = self.root + "/etc/determinity/gateway/acl.json"
        u = h.run(["bash", h.INSTALL, "--root", self.root, "--uninstall"])
        self.assertEqual(u.returncode, 0, u.stdout)
        self.assertFalse(os.path.exists(cfg))
        self.assertEqual(h.slurp(cfg + ".bak"), '{"edited": true}\n')
        self.assertEqual(h.slurp(nft + ".bak"), "# edited\n")
        self.assertFalse(os.path.exists(clean + ".bak"))  # unedited: no copy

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
        # --force overrides collisions only, never the version
        r = h.install(bad, "--force")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("not a supported version", r.stdout)
        self.assertFalse(os.path.exists(bad + "/usr/local/sbin"))
        unread = h.make_root(tag=None)
        self.addCleanup(shutil.rmtree, unread, True)
        r = h.install(unread)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("warning: cannot read TRINITY_IMAGE_TAG", r.stdout)

    def test_target_is_rc1_and_stock_v105_is_refused(self):
        rel = json.loads(h.slurp(os.path.join(h.REPO, "release.json")))
        self.assertEqual(rel["tested_upstream"]["tag"], "v1.1.0-rc1")
        self.assertEqual(rel["supported_upstream_tags"], ["v1.1.0-rc1"])
        r = h.install(self.root)  # make_root writes TRINITY_IMAGE_TAG=v1.1.0-rc1
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("warning:", r.stdout.replace("warning: nft", "").replace("warning: listeners", ""))
        old = h.make_root(tag="v1.0.5")
        self.addCleanup(shutil.rmtree, old, True)
        r = h.install(old)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("install: stock version v1.0.5 is not a supported version (v1.1.0-rc1)", r.stdout)

    def test_last_image_tag_definition_wins(self):
        h.spit(self.root + h.TDIR + "/.env", "TRINITY_IMAGE_TAG=v0.9.0\nTRINITY_IMAGE_TAG=v1.1.0-rc1\n")
        self.assertEqual(h.install(self.root).returncode, 0)
        h.spit(self.root + h.TDIR + "/.env", "TRINITY_IMAGE_TAG=v1.1.0-rc1\nTRINITY_IMAGE_TAG=v0.9.0\n")
        other = h.install(self.root, "--dry-run")
        self.assertEqual(other.returncode, 2, other.stdout)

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
