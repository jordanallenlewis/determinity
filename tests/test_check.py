import os
import re
import shutil
import tempfile
import unittest

import helpers as h

PATCH = os.path.join(h.REPO, "layer", "patches", "stuck-threshold.py")


def patch_strings():
    """The exact messages from the patch script (so a wording change there breaks this test)."""
    src = h.slurp(PATCH)
    tag = re.search(r'^TAG = "(.*)"', src, re.M).group(1)
    # the failure lines the tests below feed to the checker must still be what the patch prints
    for frag in ("target line missing, NOT applied (no single whole-line match for: ", "does not compile (",
                 "), NOT applied", "cannot read ", "; NOT applied", "already applied", "applied"):
        assert frag in src, frag
    return tag


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.root = h.make_root()
        self.addCleanup(shutil.rmtree, self.root, True)
        h.install(self.root, "--components", h.NO_UI_MARK)  # the ui-mark check: test_ui_mark.py
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def log(self, *lines):
        p = os.path.join(self.tmp, "backend.log")
        h.spit(p, "\n".join(lines) + "\n", "w")
        return p

    def test_clean_install_with_applied_line(self):
        r = h.check(self.root, "--log", self.log("starting", "stuck-threshold patch: applied", "up"))
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("clean", r.stdout)

    def test_already_applied(self):
        r = h.check(self.root, "--log", self.log("stuck-threshold patch: already applied"))
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_already_applied_by_preview_0010(self):
        line = "stuck-threshold patch: already applied (upstream-preview patch 0010)"
        self.assertIn("already applied (upstream-preview patch 0010)", h.slurp(PATCH))  # what the patch prints
        r = h.check(self.root, "--log", self.log("trinity-backend  | " + line))
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("PASS (%s)" % line, r.stdout)

    def test_compose_prefixed_line(self):
        r = h.check(self.root, "--log", self.log("trinity-backend  | stuck-threshold patch: already applied"))
        self.assertEqual(r.returncode, 0, r.stdout)
        r = h.check(self.root, "--log", self.log("backend-1  | stuck-threshold patch: applied"))
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_not_applied_target_missing(self):
        self.assertEqual(patch_strings(), "stuck-threshold patch:")
        line = ("stuck-threshold patch: target line missing, NOT applied (no single whole-line match for: "
                "'timeout: float = 10.0'); check whether upstream fixed it and remove this patch")
        r = h.check(self.root, "--log", self.log(line))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ALERT: stuck-threshold patch: backend reports", r.stdout)
        r = h.check(self.root, "--log", self.log("trinity-backend  | " + line))
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_not_applied_does_not_compile(self):
        line = "stuck-threshold patch: patched source does not compile (invalid syntax (<string>, line 1)), NOT applied"
        r = h.check(self.root, "--log", self.log(line))
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_cannot_read_target(self):
        line = "stuck-threshold patch: cannot read /app/services/monitoring_service.py: [Errno 2] x; NOT applied"
        self.assertEqual(h.check(self.root, "--log", self.log(line)).returncode, 1)

    def test_applied_as_substring_is_not_a_pass(self):
        r = h.check(self.root, "--log", self.log("note: stuck-threshold patch: applied later", "x stuck-threshold patch: applied"))
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_ok_line_after_earlier_failure_passes(self):
        r = h.check(self.root, "--log", self.log("stuck-threshold patch: target line missing, NOT applied (x)",
                                                 "stuck-threshold patch: already applied"))
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_failure_after_earlier_ok_line_is_an_alert(self):
        # the last status line decides: a restart that failed after a good start is reported
        r = h.check(self.root, "--log", self.log("stuck-threshold patch: applied",
                                                 "backend-1  | stuck-threshold patch: target line missing, NOT applied (x)"))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ALERT: stuck-threshold patch: backend reports: stuck-threshold patch: target line missing",
                      r.stdout)

    def test_traceback_after_the_latest_start_is_not_a_pass(self):
        # an earlier start applied; the latest start died with a traceback and no status line
        r = h.check(self.root, "--log", self.log("backend-1  | stuck-threshold patch: start",
                                                 "backend-1  | stuck-threshold patch: applied",
                                                 "backend-1  | stuck-threshold patch: start",
                                                 "backend-1  | Traceback (most recent call last):",
                                                 "backend-1  | PermissionError: [Errno 13] Permission denied"))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertNotIn("PASS", r.stdout)
        self.assertIn("ALERT: stuck-threshold patch: backend reports: no status line after the latest start", r.stdout)
        # the same start with its status line passes
        r = h.check(self.root, "--log", self.log("stuck-threshold patch: start", "stuck-threshold patch: applied"))
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_missing_line_and_missing_log(self):
        self.assertEqual(h.check(self.root, "--log", self.log("nothing here")).returncode, 1)
        r = h.check(self.root, "--log", os.path.join(self.tmp, "absent.log"))
        self.assertNotEqual(r.returncode, 0)

    def test_no_wrapper_no_log_is_an_alert(self):
        os.remove(self.root + "/usr/local/sbin/determinity-trinity")
        r = h.check(self.root)
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_edited_file_is_drift(self):
        h.spit(self.root + "/usr/local/sbin/determinity-gateway", "# edit\n", "a")
        r = h.check(self.root, "--no-log")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("drift: /usr/local/sbin/determinity-gateway", r.stdout)

    def test_deleted_file_is_drift(self):
        os.remove(self.root + "/srv/trinity/patches/stuck-threshold.py")
        r = h.check(self.root, "--no-log")
        self.assertEqual(r.returncode, 1)
        self.assertIn("missing: /srv/trinity/patches/stuck-threshold.py", r.stdout)

    def test_edited_config_is_a_note_not_drift(self):
        h.spit(self.root + "/etc/determinity/gateway/acl.json", '{"x": []}\n', "w")
        r = h.check(self.root, "--no-log")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("note: edited config", r.stdout)

    def test_no_record_is_an_alert(self):
        r = h.check(tempfile.mkdtemp(), "--no-log")
        self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main()
