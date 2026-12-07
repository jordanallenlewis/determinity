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
        # everything is back except the comments-only agents.nft (M4) and the folders that hold it
        after = h.snapshot(self.root)
        left = {"etc/determinity/firewall", "etc/determinity/firewall/agents.nft"}  # /etc/determinity was there
        self.assertEqual({k: v for k, v in after.items() if k not in left}, before)
        self.assertEqual(set(after) - set(before), left)
        self.assertIn("next: recreate the four services without the add-on's override: cd /srv/trinity && docker compose "
                      "-p trinity -f docker-compose.hosted.yml up -d --force-recreate backend frontend scheduler mcp-server", u.stdout)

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

    def test_uninstall_carries_on_past_missing_pieces(self):
        # a foreign file the add-on replaced (so it has a backup), then the firewall folder and the backup go
        os.makedirs(self.root + "/usr/local/sbin")
        wrapper = self.root + "/usr/local/sbin/determinity-trinity"
        h.spit(wrapper, "#!/bin/sh\necho mine\n")
        self.assertEqual(h.install(self.root).returncode, 0)
        shutil.rmtree(self.root + "/etc/determinity/firewall")
        shutil.rmtree(self.root + "/var/lib/determinity-addon/backups")
        u = h.run(["bash", h.INSTALL, "--root", self.root, "--uninstall"])
        self.assertEqual(u.returncode, 0, u.stdout)
        self.assertNotIn("Traceback", u.stdout)
        warns = [ln for ln in u.stdout.splitlines() if ln.startswith("warning:")]
        self.assertEqual(len(warns), 2, u.stdout)  # one line per missing piece
        self.assertIn("warning: /etc/determinity/firewall is gone", u.stdout)
        self.assertIn("warning: backup of /usr/local/sbin/determinity-trinity (sha256 ", u.stdout)
        self.assertIn("2 missing piece(s) skipped", u.stdout)
        # it carried on: the other files are gone and the record is removed at the end
        self.assertFalse(os.path.exists(self.root + "/usr/local/sbin/determinity-gateway"))
        self.assertFalse(os.path.exists(self.root + "/var/lib/determinity-addon/install-record.json"))

    def test_second_bak_never_overwrites_the_first(self):
        cfg = self.root + "/etc/determinity/gateway/actions.json"
        for edit in ('{"first": 1}\n', '{"second": 2}\n'):
            self.assertEqual(h.install(self.root).returncode, 0)
            h.spit(cfg, edit)
            self.assertEqual(h.run(["bash", h.INSTALL, "--root", self.root, "--uninstall"]).returncode, 0)
        self.assertEqual(h.slurp(cfg + ".bak"), '{"first": 1}\n')
        later = [n for n in os.listdir(os.path.dirname(cfg)) if n.startswith("actions.json.bak.")]
        self.assertEqual(len(later), 1, later)
        self.assertRegex(later[0], r"^actions\.json\.bak\.\d{8}T\d{6}Z$")
        self.assertEqual(h.slurp(os.path.join(os.path.dirname(cfg), later[0])), '{"second": 2}\n')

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

    def assert_refused_in_pin_mode(self, root, says):
        """rc 2, the value named, the way out given, nothing written, with and without --force (dry run too)."""
        before = h.snapshot(root)
        for extra in ((), ("--force",), ("--dry-run",)):
            r = h.install(root, *extra)
            self.assertEqual(r.returncode, 2, (extra, r.stdout))
            self.assertIn(says, r.stdout)
            self.assertIn("nothing written", r.stdout)
            self.assertIn("Set TRINITY_IMAGE_TAG=v1.1.0-rc1 if the box runs v1.1.0-rc1, or use the add-on release "
                          "made for its version.", r.stdout)
            self.assertEqual(h.actions(r.stdout), {}, r.stdout)
            self.assertEqual(h.snapshot(root), before)

    def test_pin_mode_refuses_latest(self):
        # upstream's .env.example ships TRINITY_IMAGE_TAG=latest; latest is not rc1, and rc1 migrates the database
        h.spit(self.root + h.TDIR + "/.env", "TRINITY_IMAGE_TAG=latest\n")
        self.assert_refused_in_pin_mode(self.root, "install: TRINITY_IMAGE_TAG=latest is not a version")

    def test_pin_mode_refuses_empty(self):
        h.spit(self.root + h.TDIR + "/.env", "TRINITY_IMAGE_TAG=\n")
        self.assert_refused_in_pin_mode(self.root, "install: TRINITY_IMAGE_TAG is empty")

    def test_pin_mode_refuses_no_tag_line(self):
        h.spit(self.root + h.TDIR + "/.env", "SECRET_KEY=x\n")
        self.assert_refused_in_pin_mode(self.root, "install: TRINITY_IMAGE_TAG is not set in /srv/trinity/.env")

    def test_pin_mode_refuses_no_env_file(self):
        root = h.make_root(tag=None)
        self.addCleanup(shutil.rmtree, root, True)
        self.assert_refused_in_pin_mode(root, "install: TRINITY_IMAGE_TAG cannot be read: no /srv/trinity/.env")

    def test_pin_mode_refuses_unreadable_env(self):
        env = self.root + h.TDIR + "/.env"
        os.remove(env)
        os.mkdir(env)  # open() fails on it, as on a file this user cannot read, and the snapshot still works
        self.assert_refused_in_pin_mode(self.root, "install: TRINITY_IMAGE_TAG cannot be read: /srv/trinity/.env is "
                                                   "not readable")

    def image_vars(self, which=None):
        rel = json.loads(h.slurp(os.path.join(h.REPO, "release.json")))["images"]["services"]
        return "".join("%s=local/trinity-%s:preview\n" % (r["variable"], svc) for svc, r in sorted(rel.items())
                       if which is None or svc in which)

    def test_mixed_image_variables_refused(self):
        h.spit(self.root + h.TDIR + "/.env", self.image_vars(["backend"]), "a")
        before = h.snapshot(self.root)
        for extra in ((), ("--force",), ("--dry-run",)):
            r = h.install(self.root, *extra)
            self.assertEqual(r.returncode, 2, (extra, r.stdout))
            self.assertIn("install: mixed images: TRINITY_FRONTEND_IMAGE, TRINITY_MCP_SERVER_IMAGE, "
                          "TRINITY_SCHEDULER_IMAGE unset; nothing written", r.stdout)
            self.assertEqual(h.snapshot(self.root), before)
        # the image variables only matter with the compose override
        self.assertEqual(h.install(self.root, "--components", "stuck-patch").returncode, 0)

    def test_override_mode_installs_and_says_it_is_outside_the_gate(self):
        h.spit(self.root + h.TDIR + "/.env", "TRINITY_IMAGE_TAG=latest\n" + self.image_vars())
        r = h.install(self.root)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("warning: TRINITY_IMAGE_TAG=latest is not a version; override mode", r.stdout)
        self.assertIn("note: override mode: the four TRINITY_<SVC>_IMAGE values choose the images, and the version "
                      "gate (release.json on_unknown_version) does not cover them", r.stdout)
        # an explicit unsupported version is still refused in override mode
        h.spit(self.root + h.TDIR + "/.env", "TRINITY_IMAGE_TAG=v1.0.6\n" + self.image_vars())
        self.assertEqual(h.install(self.root, "--dry-run").returncode, 2)

    def test_pin_mode_says_the_services_move_to_the_pins(self):
        r = h.install(self.root)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("note: pin mode: the next determinity-trinity up -d runs backend, frontend, scheduler and "
                      "mcp-server at the release.json digests (v1.1.0-rc1)", r.stdout)

    def test_version_without_v_is_the_same_version(self):
        h.spit(self.root + h.TDIR + "/.env", "TRINITY_IMAGE_TAG=1.1.0-rc1\n")
        r = h.install(self.root)
        self.assertEqual(r.returncode, 0, r.stdout)
        h.spit(self.root + h.TDIR + "/.env", "TRINITY_IMAGE_TAG=1.0.6\n")
        self.assertEqual(h.install(self.root, "--dry-run").returncode, 2)

    def test_export_lines_are_read(self):
        h.spit(self.root + h.TDIR + "/.env", "export TRINITY_IMAGE_TAG=v1.0.6\n")
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("stock version v1.0.6 is not a supported version", r.stdout)
        h.spit(self.root + h.TDIR + "/.env", "export TRINITY_IMAGE_TAG=v1.1.0-rc1\n" + self.image_vars(["backend"]).replace(
            "TRINITY_", "export TRINITY_", 1))
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("mixed images", r.stdout)

    def test_dry_run_lists_collisions_before_a_version_refusal(self):
        h.spit(self.root + h.TDIR + "/.env", "TRINITY_IMAGE_TAG=v1.0.5\n")
        os.makedirs(self.root + "/etc/homeserver")
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("collision: dir /etc/homeserver", r.stdout)
        self.assertIn("not a supported version", r.stdout)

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
