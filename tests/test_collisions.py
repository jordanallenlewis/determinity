"""install.sh refuses to install next to an older hs-* layer unless --force, and --dry-run lists what it found."""
import os
import shutil
import sys
import tempfile
import unittest

import helpers as h

GATEWAY_PORT = 8780  # Environment=GATEWAY_PORT= in layer/gateway/gateway.service
GATE_PORT = 8783     # HS_GATE_ADDR default in layer/caddy/determinity-trinity-gate

TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def tcp_line(n, ip_hex, port, state="0A"):
    return "%4d: %s:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000     0        0 1%04d 1\n" % (
        n, ip_hex, port, state, n)


class CollisionTests(unittest.TestCase):
    def setUp(self):
        self.root = h.make_root()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.bin = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.bin, True)

    def old_layer(self):
        sd = self.root + "/etc/systemd/system"
        os.makedirs(sd + "/multi-user.target.wants")
        h.spit(sd + "/hs-gateway.service", "[Service]\nExecStart=/bin/true\n")
        os.symlink("../hs-gateway.service", sd + "/multi-user.target.wants/hs-gateway.service")
        h.spit(sd + "/hs-caretaker.timer", "[Timer]\n")
        h.spit(sd + "/other.service", "[Service]\n")
        os.makedirs(self.root + "/etc/homeserver")
        h.spit(self.root + "/etc/homeserver/x", "x\n")

    def fake_nft(self, out, rc=0):
        p = os.path.join(self.bin, "nft")
        h.spit(p, "#!%s\nimport sys\nsys.stdout.write(%r)\nsys.exit(%d)\n" % (sys.executable, out, rc))
        os.chmod(p, 0o755)
        return p

    def listeners(self, *lines):
        os.makedirs(self.root + "/proc/net", exist_ok=True)
        h.spit(self.root + "/proc/net/tcp", TCP_HEADER + "".join(lines))

    def test_clean_root_has_no_collisions(self):
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("collision:", r.stdout)

    def test_dry_run_lists_old_layer_and_writes_nothing(self):
        self.old_layer()
        before = h.snapshot(self.root)
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("collision: unit hs-caretaker.timer", r.stdout)
        self.assertIn("collision: dir /etc/homeserver", r.stdout)
        self.assertEqual(r.stdout.count("collision: unit hs-gateway.service"), 1, r.stdout)  # unit + wants link
        self.assertNotIn("other.service", r.stdout)
        self.assertIn("a real install would refuse", r.stdout)
        self.assertGreater(h.actions(r.stdout).get("new", 0), 10)  # the plan is still shown
        self.assertEqual(h.snapshot(self.root), before)

    def test_real_install_refuses_and_writes_nothing(self):
        self.old_layer()
        before = h.snapshot(self.root)
        r = h.install(self.root)
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("collision: unit hs-gateway.service", r.stdout)
        self.assertIn("nothing written", r.stdout)
        self.assertEqual(h.actions(r.stdout), {}, r.stdout)
        self.assertEqual(h.snapshot(self.root), before)

    def test_force_installs_and_still_prints(self):
        self.old_layer()
        r = h.install(self.root, "--force")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("collision: unit hs-gateway.service", r.stdout)
        self.assertIn("collision: dir /etc/homeserver", r.stdout)
        self.assertIn("--force given", r.stdout)
        self.assertTrue(os.path.isfile(self.root + "/usr/local/sbin/determinity-gateway"))
        # the old layer is never touched
        self.assertTrue(os.path.isfile(self.root + "/etc/systemd/system/hs-gateway.service"))
        self.assertTrue(os.path.isfile(self.root + "/etc/homeserver/x"))

    def test_units_in_every_systemd_path(self):
        for d in ("/usr/local/lib/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system",
                  "/run/systemd/system"):
            os.makedirs(self.root + d, exist_ok=True)
            name = "hs-%s.service" % d.strip("/").split("/")[0]
            h.spit(self.root + d + "/" + name, "[Service]\n")
            h.spit(self.root + d + "/plain.service", "[Service]\n")
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("collision: unit hs-usr.service  (/usr/local/lib/systemd/system)", r.stdout)
        self.assertIn("collision: unit hs-lib.service  (/lib/systemd/system)", r.stdout)
        self.assertIn("collision: unit hs-usr.service  (/usr/lib/systemd/system)", r.stdout)
        self.assertIn("collision: unit hs-run.service  (/run/systemd/system)", r.stdout)
        self.assertNotIn("plain.service", r.stdout)

    def test_cron_jobs(self):
        os.makedirs(self.root + "/etc/cron.d")
        h.spit(self.root + "/etc/cron.d/hs-backup", "0 3 * * * root /usr/local/sbin/hs-backup\n")
        h.spit(self.root + "/etc/cron.d/other", "0 3 * * * root /usr/bin/true\n")
        h.spit(self.root + "/etc/crontab", "# m h dom mon dow user command\n# 5 * * * * root hs-old\n"
                                           "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"
                                           "*/5 * * * * root /usr/local/sbin/hs-caretaker run\n")
        os.makedirs(self.root + "/var/spool/cron/crontabs")
        h.spit(self.root + "/var/spool/cron/crontabs/ops", "@reboot hs-desk --once\n0 1 * * * echo ths-x\n")
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("collision: cron /etc/cron.d/hs-backup", r.stdout)
        self.assertNotIn("/etc/cron.d/other", r.stdout)
        self.assertIn("collision: cron /etc/crontab:4  (runs an hs-* command)", r.stdout)
        self.assertNotIn("/etc/crontab:2", r.stdout)  # a commented line
        self.assertNotIn("/etc/crontab:3", r.stdout)
        self.assertIn("collision: cron /var/spool/cron/crontabs/ops:1", r.stdout)
        self.assertNotIn("crontabs/ops:2", r.stdout)  # "ths-x" is not an hs- command

    def test_old_commands_in_sbin(self):
        os.makedirs(self.root + "/usr/local/sbin")
        h.spit(self.root + "/usr/local/sbin/hs-capguard", "#!/bin/sh\n")
        h.spit(self.root + "/usr/local/sbin/hs-trinity", "#!/bin/sh\n")  # the fork-era compose wrapper
        h.spit(self.root + "/usr/local/sbin/trinity",
               "#!/bin/sh\nexec docker compose -p trinity -f docker-compose.hosted.yml \"$@\"\n")
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("collision: command /usr/local/sbin/hs-capguard", r.stdout)
        self.assertIn("collision: command /usr/local/sbin/hs-trinity", r.stdout)
        self.assertIn("collision: command /usr/local/sbin/trinity  (older compose wrapper)", r.stdout)
        # a different program that happens to be called trinity is not the old wrapper
        h.spit(self.root + "/usr/local/sbin/trinity", "#!/bin/sh\necho unrelated\n")
        self.assertNotIn("/usr/local/sbin/trinity", h.install(self.root, "--dry-run").stdout)

    def test_collision_exit_code_differs_from_usage_error(self):
        self.old_layer()
        self.assertEqual(h.install(self.root, "--dry-run").returncode, 3)
        self.assertEqual(h.install(self.root).returncode, 3)
        self.assertEqual(h.install(self.root, "--components", "nope").returncode, 2)
        usage = h.run(["bash", h.INSTALL, "--help"]).stdout
        self.assertIn("3 collisions", usage)
        self.assertIn("3 collisions", h.slurp(os.path.join(h.REPO, "README.md")))

    def test_listener_on_gateway_or_gate_port(self):
        self.listeners(tcp_line(0, "010200C0", GATEWAY_PORT),        # 192.0.2.1:8780 LISTEN (documentation range)
                       tcp_line(1, "0100007F", GATE_PORT),           # 127.0.0.1:8783 LISTEN
                       tcp_line(2, "0100007F", 8000),                # Trinity backend: not ours
                       tcp_line(3, "0100007F", GATEWAY_PORT, "01"))  # ESTABLISHED: not a listener
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("collision: listener 192.0.2.1:%d" % GATEWAY_PORT, r.stdout)
        self.assertIn("gateway port, layer/gateway/gateway.service", r.stdout)
        self.assertIn("collision: listener 127.0.0.1:%d" % GATE_PORT, r.stdout)
        self.assertNotIn(":8000", r.stdout)
        self.assertEqual(r.stdout.count("collision: listener"), 2, r.stdout)
        # only the components that bring a listener up are checked
        r = h.install(self.root, "--dry-run", "--components", "ops")
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_own_gateway_on_upgrade_is_not_a_collision(self):
        self.assertEqual(h.install(self.root).returncode, 0)
        self.listeners(tcp_line(0, "010200C0", GATEWAY_PORT), tcp_line(1, "0100007F", GATE_PORT))
        r = h.install(self.root)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("collision:", r.stdout)

    def test_ports_follow_the_layer_files(self):
        sys.path.insert(0, os.path.join(h.REPO, "lib"))
        try:
            import installer
        finally:
            sys.path.pop(0)
        ports = installer.addon_ports(h.REPO, ["gateway", "caddy"])
        self.assertEqual(sorted(ports), [GATEWAY_PORT, GATE_PORT])

    def test_nft_tables(self):
        nft = self.fake_nft("table inet filter\ntable inet homeserver_agents\ntable ip nat\n"
                            "table inet determinity_agents\n")
        r = h.install(self.root, "--dry-run", "--nft", nft)
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("collision: nft-table inet homeserver_agents", r.stdout)
        self.assertIn("collision: nft-table inet determinity_agents", r.stdout)
        self.assertIn("did not load it", r.stdout)
        self.assertNotIn("inet filter", r.stdout)
        self.assertNotIn("ip nat", r.stdout)

    def test_own_firewall_table_is_not_a_collision(self):
        self.assertEqual(h.install(self.root).returncode, 0)
        rec_path = self.root + "/var/lib/determinity-addon/install-record.json"
        h.spit(rec_path, h.slurp(rec_path).replace('"firewall_loaded": false', '"firewall_loaded": true'))
        nft = self.fake_nft("table inet determinity_agents\n")
        r = h.install(self.root, "--dry-run", "--nft", nft)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("collision:", r.stdout)

    def test_unreadable_nft_warns(self):
        nft = self.fake_nft("Operation not permitted\n", rc=1)
        r = h.install(self.root, "--dry-run", "--nft", nft)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("warning: nft tables not checked (Operation not permitted)", r.stdout)

    def test_own_table_loaded_by_hand_is_not_a_collision(self):
        # firewall README steps 3 and 5 load and persist the table by hand: the record holds agents.nft, and
        # firewall_loaded stays false. --enable is the re-run the installer asks for.
        self.assertEqual(h.install(self.root).returncode, 0)
        nft = self.fake_nft("table inet determinity_agents\n")
        r = h.install(self.root, "--enable", "--nft", nft)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("collision:", r.stdout)
        # without the add-on's record the same table is someone else's
        other = h.make_root()
        self.addCleanup(shutil.rmtree, other, True)
        self.assertEqual(h.install(other, "--dry-run", "--nft", nft).returncode, 3)

    def test_old_table_collides_even_without_load_firewall(self):
        nft = self.fake_nft("table inet homeserver_agents\n")
        r = h.install(self.root, "--dry-run", "--nft", nft)
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("collision: nft-table inet homeserver_agents", r.stdout)

    def test_old_units_not_named_hs(self):
        # the older layer's broker, merge gate, signer and gateway units (unit text as the older layer ships it)
        sd = self.root + "/etc/systemd/system"
        os.makedirs(sd)
        h.spit(sd + "/ghbroker.service", "[Service]\nExecStart=/usr/bin/python3 -I /usr/local/sbin/hs-ghbroker\n")
        h.spit(sd + "/merge-gate.service", "[Service]\nExecStart=/usr/local/sbin/hs-merge-gate --once\n")
        h.spit(sd + "/merge-gate.timer", "[Timer]\nOnUnitActiveSec=1min\nUnit=merge-gate.service\n")
        h.spit(sd + "/review-signer.socket", "[Unit]\nConditionPathExists=!/etc/homeserver/review-signer.disable\n")
        h.spit(sd + "/review-signer@.service", "[Service]\nExecStart=/usr/bin/python3 -I /usr/local/sbin/hs-review-signer\n")
        h.spit(sd + "/gateway.service", "[Service]\nEnvironment=GATEWAY_ACL=/etc/homeserver/gateway/acl.json\n")
        h.spit(sd + "/unrelated.service", "[Service]\nExecStart=/usr/bin/true\n")
        h.spit(sd + "/unrelated.timer", "[Timer]\nOnCalendar=daily\n")
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 3, r.stdout)
        for u in ("ghbroker.service", "merge-gate.service", "merge-gate.timer", "review-signer.socket",
                  "review-signer@.service", "gateway.service"):
            self.assertIn("collision: unit %s  (/etc/systemd/system, reads the older layer: " % u, r.stdout)
        self.assertIn("merge-gate.timer  (/etc/systemd/system, reads the older layer: starts merge-gate.service)",
                      r.stdout)
        self.assertNotIn("unrelated", r.stdout)

    def test_add_on_units_are_not_old_units(self):
        self.assertEqual(h.install(self.root).returncode, 0)
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("collision:", r.stdout)

    def test_leftover_old_compose_files(self):
        for n in ("docker-compose.box.yml", "release.env"):
            h.spit(self.root + h.TDIR + "/" + n, "x\n")
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("collision: file /srv/trinity/docker-compose.box.yml  (older compose layer", r.stdout)
        self.assertIn("collision: file /srv/trinity/release.env  (older compose layer", r.stdout)

    @unittest.skipIf(os.geteuid() == 0, "root can read a mode 000 directory")
    def test_unreadable_spool_warns(self):
        spool = self.root + "/var/spool/cron/crontabs"
        os.makedirs(spool)
        h.spit(spool + "/ops", "@reboot hs-desk --once\n")
        os.chmod(spool, 0)
        self.addCleanup(os.chmod, spool, 0o700)
        r = h.install(self.root, "--dry-run")
        self.assertIn("warning: /var/spool/cron/crontabs is not readable (run as root): user crontabs not checked",
                      r.stdout)

    def test_cron_d_any_name_and_periodic_dirs(self):
        os.makedirs(self.root + "/etc/cron.d")
        h.spit(self.root + "/etc/cron.d/backups", "SHELL=/bin/sh\n0 3 * * * root /usr/local/sbin/hs-backup\n"
                                                  "@daily root /usr/bin/true\n")
        for d in ("hourly", "daily", "weekly", "monthly"):
            os.makedirs(self.root + "/etc/cron." + d)
            h.spit(self.root + "/etc/cron.%s/hs-%s" % (d, d), "#!/bin/sh\n")
            h.spit(self.root + "/etc/cron.%s/logrotate" % d, "#!/bin/sh\n")
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("collision: cron /etc/cron.d/backups:2  (runs an hs-* command)", r.stdout)
        self.assertNotIn("/etc/cron.d/backups:1", r.stdout)
        self.assertNotIn("/etc/cron.d/backups:3", r.stdout)
        for d in ("hourly", "daily", "weekly", "monthly"):
            self.assertIn("collision: cron /etc/cron.%s/hs-%s" % (d, d), r.stdout)
        self.assertNotIn("logrotate", r.stdout)

    def test_cron_matches_commands_not_any_hs_word(self):
        os.makedirs(self.root + "/etc")
        h.spit(self.root + "/etc/crontab", "0 4 * * * root rsync -a /srv/photos /mnt/hs-archive\n"
                                           "0 5 * * * root cd / && hs-nightly --quiet\n"
                                           "0 6 * * * root echo hs-not-a-command\n")
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertNotIn("/etc/crontab:1", r.stdout)
        self.assertIn("collision: cron /etc/crontab:2  (runs an hs-* command)", r.stdout)
        self.assertNotIn("/etc/crontab:3", r.stdout)

    def test_own_trinity_wrapper_is_not_an_old_wrapper(self):
        os.makedirs(self.root + "/usr/local/sbin")
        own = self.root + "/usr/local/sbin/trinity"
        # the compose README's wrapper, copied as `trinity`
        shutil.copy(os.path.join(h.REPO, "layer", "compose", "trinity"), own)
        r = h.install(self.root, "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("older compose wrapper", r.stdout)
        # a link to the installed determinity-trinity, on a re-install
        os.remove(own)
        self.assertEqual(h.install(self.root).returncode, 0)
        os.symlink("determinity-trinity", own)
        r = h.install(self.root)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("older compose wrapper", r.stdout)


if __name__ == "__main__":
    unittest.main()
