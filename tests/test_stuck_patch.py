"""The stuck-threshold patch script: applied, already applied, target missing, substring-only matches."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import helpers as h

PATCH = os.path.join(h.REPO, "layer", "patches", "stuck-threshold.py")
COMPOSE = os.path.join(h.REPO, "layer", "compose", "docker-compose.determinity.yml")

# The three upstream places the patch rewrites, as they appear in src/backend/services/monitoring_service.py
# at Trinity v1.0.5 (same indentation). check_network_health also has a bare `timeout: float = 10.0` line.
UPSTREAM = '''from datetime import datetime, timedelta


class BusinessHealthCheck:
    pass


async def check_network_health(
    agent_name: str,
    timeout: float = 10.0
) -> dict:
    return {}


async def check_business_health(
    agent_name: str,
    timeout: float = 10.0
) -> BusinessHealthCheck:
    if True:
        if True:
            if True:
                stuck_threshold = datetime.utcnow() - timedelta(minutes=30)
    return BusinessHealthCheck()


async def perform_health_check(agent_name, config):
    return await asyncio.gather(
        check_network_health(agent_name, config.http_timeout),
        check_business_health(agent_name, config.http_timeout)
    )
'''

APPLIED_LINES = [
    "    timeout: float = 10.0,",
    "    stuck_threshold_s: int = 1800",
    "                stuck_threshold = datetime.utcnow() - timedelta(seconds=stuck_threshold_s)",
    "        check_business_health(agent_name, config.http_timeout, stuck_threshold_s=config.stuck_execution_threshold)",
]


class StuckPatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.target = os.path.join(self.tmp, "monitoring_service.py")

    def run_patch(self, text=None):
        if text is not None:
            h.spit(self.target, text)
        env = dict(os.environ, STUCK_PATCH_TARGET=self.target)
        return subprocess.run([sys.executable, "-I", PATCH], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, env=env)

    def test_applied(self):
        r = self.run_patch(UPSTREAM)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "stuck-threshold patch: applied")
        self.assertEqual(r.stderr, "")
        lines = h.slurp(self.target).splitlines()
        for want in APPLIED_LINES:
            self.assertIn(want, lines)
        self.assertNotIn("minutes=30", h.slurp(self.target))
        # the network check's own `timeout` line is untouched
        self.assertIn("    timeout: float = 10.0\n) -> dict:", h.slurp(self.target))
        compile(h.slurp(self.target), self.target, "exec")

    def test_already_applied(self):
        self.run_patch(UPSTREAM)
        once = h.slurp(self.target)
        r = self.run_patch()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "stuck-threshold patch: already applied")
        self.assertEqual(h.slurp(self.target), once)

    def test_target_line_missing_exits_nonzero(self):
        changed = UPSTREAM.replace("timedelta(minutes=30)", "timedelta(minutes=45)")
        r = self.run_patch(changed)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")
        err = r.stderr.strip().splitlines()
        self.assertEqual(len(err), 1, r.stderr)
        self.assertTrue(err[0].startswith("stuck-threshold patch: target line missing, NOT applied"), err[0])
        self.assertIn("stuck_threshold = datetime.utcnow() - timedelta(minutes=30)", err[0])
        self.assertEqual(h.slurp(self.target), changed)  # nothing written

    def test_unreadable_target_exits_nonzero(self):
        r = self.run_patch()  # the target does not exist
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(r.stderr.startswith("stuck-threshold patch: cannot read "), r.stderr)
        self.assertFalse(os.path.exists(self.target))

    def test_substring_only_match_is_not_applied(self):
        # every patched text is present, but only inside longer lines: not a whole-line match
        fake = UPSTREAM + "\n# stuck_threshold_s: int = 1800\n" + "\n".join(
            "x = 1  # " + ln.strip() for ln in APPLIED_LINES) + "\n"
        r = self.run_patch(fake)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "stuck-threshold patch: applied")  # applied, not "already applied"
        self.assertNotIn("minutes=30", h.slurp(self.target))

    def test_substring_only_original_is_target_missing(self):
        # the original line exists only inside a longer line: refused, nothing written
        fake = UPSTREAM.replace("        check_business_health(agent_name, config.http_timeout)\n",
                                "        x = check_business_health(agent_name, config.http_timeout)\n")
        r = self.run_patch(fake)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("check_business_health(agent_name, config.http_timeout)", r.stderr)
        self.assertEqual(h.slurp(self.target), fake)

    def test_half_applied_is_refused(self):
        half = UPSTREAM.replace("timedelta(minutes=30)", "timedelta(seconds=stuck_threshold_s)")
        r = self.run_patch(half)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(h.slurp(self.target), half)

    # Real upstream monitoring_service.py at each tag, and the same file with upstream-preview patch 0010 applied
    # (git apply, monitoring_service.py part only): tests/fixtures/upstream/.
    FIXTURES = os.path.join(h.REPO, "tests", "fixtures", "upstream")

    def fixture(self, name):
        return h.slurp(os.path.join(self.FIXTURES, "monitoring_service-%s.py" % name))

    def test_real_upstream_stock_files_are_applied(self):
        for tag in ("v1.0.5", "v1.1.0-rc1"):
            with self.subTest(tag=tag):
                r = self.run_patch(self.fixture(tag))
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stdout.strip(), "stuck-threshold patch: applied")
                self.assertNotIn("timedelta(minutes=30)", h.slurp(self.target))
                compile(h.slurp(self.target), self.target, "exec")

    def test_upstream_preview_0010_is_already_applied(self):
        for tag in ("v1.0.5-plus-0010", "v1.1.0-rc1-plus-0010"):
            with self.subTest(tag=tag):
                src = self.fixture(tag)
                r = self.run_patch(src)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stdout.strip(), "stuck-threshold patch: already applied (upstream-preview patch 0010)")
                self.assertEqual(r.stderr, "")
                self.assertEqual(h.slurp(self.target), src)  # nothing written

    def test_neither_form_still_exits_nonzero(self):
        src = self.fixture("v1.1.0-rc1-plus-0010").replace(
            "timedelta(seconds=stuck_threshold_s)", "timedelta(minutes=45)")
        r = self.run_patch(src)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")
        self.assertTrue(r.stderr.startswith("stuck-threshold patch: target line missing, NOT applied"), r.stderr)
        self.assertEqual(h.slurp(self.target), src)

    def test_0010_forms_with_an_original_line_left_are_not_already_applied(self):
        # all three 0010 forms present, but one original line is still there too (old_counts != [0, 0, 0]):
        # a half-patched tree, never "already applied"
        src = self.fixture("v1.1.0-rc1-plus-0010").replace(
            "timedelta(seconds=stuck_threshold_s)",
            "timedelta(seconds=stuck_threshold_s)\n        stuck_threshold = datetime.utcnow() - timedelta(minutes=30)", 1)
        r = self.run_patch(src)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("already applied", r.stdout + r.stderr)
        self.assertEqual(h.slurp(self.target), src)

    def test_unwritable_target_prints_a_status_line_and_exits_1(self):
        h.spit(self.target, UPSTREAM)
        os.chmod(self.target, 0o444)
        self.addCleanup(os.chmod, self.target, 0o644)
        if os.access(self.target, os.W_OK):
            self.skipTest("this user can write a mode 0444 file")
        r = self.run_patch()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertEqual(r.stdout, "")
        self.assertTrue(r.stderr.startswith("stuck-threshold patch: cannot write %s: " % self.target), r.stderr)
        self.assertTrue(r.stderr.strip().endswith("; NOT applied"), r.stderr)
        self.assertEqual(h.slurp(self.target), UPSTREAM)

    def run_hook(self, script):
        """Run the compose entrypoint hook with /patches pointing at a temp dir; the command is `echo started`."""
        import json
        src = h.slurp(COMPOSE)
        hook = json.loads(re.search(r'^\s*entrypoint: (\[.*\])$', src, re.M).group(1))
        self.assertEqual(hook[:2], ["sh", "-c"])
        pdir = os.path.join(self.tmp, "patches")
        os.makedirs(pdir, exist_ok=True)
        if script is not None:
            h.spit(os.path.join(pdir, "stuck-threshold.py"), script)
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir, exist_ok=True)
        if not os.path.exists(os.path.join(bindir, "python")):
            os.symlink(sys.executable, os.path.join(bindir, "python"))
        body = hook[2].replace("$$", "$").replace("/patches/", pdir + "/")
        env = dict(os.environ, PATH=bindir + os.pathsep + os.environ.get("PATH", ""))
        return subprocess.run(["sh", "-c", body] + hook[3:] + ["echo", "started"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, env=env)

    def test_compose_hook_stops_on_failure(self):
        self.assertNotIn("|| true", h.slurp(COMPOSE))
        r = self.run_hook("import sys\nprint('stuck-threshold patch: x', file=sys.stderr)\nsys.exit(1)\n")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(r.stdout, "")  # the backend command did not start

    def test_compose_hook_starts_after_success(self):
        r = self.run_hook("print('stuck-threshold patch: applied')\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), ["stuck-threshold", "patch:", "applied", "started"])
        # each run starts with one marker line, so the drift check reads only this start's status
        self.assertEqual(r.stderr.strip(), "stuck-threshold patch: start")

    def test_compose_hook_skips_when_script_absent(self):
        # after uninstall the patch file is gone but the container keeps the hook until it is recreated
        r = self.run_hook(None)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "started")
        self.assertEqual(r.stderr.strip(), "stuck-threshold patch: script absent, NOT applied")


if __name__ == "__main__":
    unittest.main()
