#!/usr/bin/env python3
"""Offline tests for the hardened agent image: Dockerfile static checks, self-test logic, entrypoint, build.sh.
No Docker needed: fake id/sudo/find/docker executables stand in. Run: python3 test_agent_image.py"""
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SELFTEST = os.path.join(HERE, "determinity-selftest")
ENTRY = os.path.join(HERE, "determinity-entry")
BUILD = os.path.join(HERE, "build.sh")


def slurp(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


def instructions(text):
    """Dockerfile instructions with continuation lines joined and comment lines dropped."""
    out, cur = [], ""
    for raw in text.splitlines():
        s = raw.strip()
        if not cur and (not s or s.startswith("#")):
            continue
        if cur and s.startswith("#"):
            continue
        if s.endswith("\\"):
            cur += s[:-1] + " "
            continue
        out.append((cur + s).strip())
        cur = ""
    if cur:
        out.append(cur.strip())
    return out


def fake(bindir, name, body):
    p = os.path.join(bindir, name)
    with open(p, "w") as fh:
        fh.write("#!/bin/sh\n" + body + "\n")
    os.chmod(p, 0o755)
    return p


class DockerfileStatic(unittest.TestCase):
    def setUp(self):
        self.text = slurp(os.path.join(HERE, "Dockerfile"))
        self.ins = instructions(self.text)

    def runs(self):
        return [i for i in self.ins if i.startswith("RUN ")]

    def test_from_trinity_base_with_tag_arg_defaulting_to_tested_tag(self):
        rel = json.loads(slurp(os.path.join(REPO, "release.json")))
        self.assertIn("ARG BASE_TAG=%s" % rel["tested_upstream"]["tag"], self.ins)
        self.assertIn("ARG BASE_IMAGE=ghcr.io/abilityai/trinity-agent-base", self.ins)
        froms = [i for i in self.ins if i.startswith("FROM ")]
        self.assertEqual(froms, ["FROM ${BASE_IMAGE}:${BASE_TAG}"])

    def test_no_sudo_package_installed(self):
        for r in self.runs():
            for m in re.finditer(r"apt-get install[^;&|]*", r):
                self.assertNotRegex(m.group(0), r"(^|\s)sudo(\s|$)", r)
        for i in self.ins:
            if i.startswith("ARG EXTRA_APT_PACKAGES"):
                self.assertNotRegex(i, r"\bsudo\b")

    def test_sudo_purged_and_sudoers_removed(self):
        body = " ".join(self.runs())
        self.assertIn("apt-get purge -y sudo", body)
        self.assertRegex(body, r"rm -rf /etc/sudoers /etc/sudoers\.d")
        self.assertIn("gpasswd -d developer sudo", body)
        self.assertRegex(body, r"-perm -4000 -o -perm -2000 \\?\)? -exec chmod ug-s")

    def test_no_nopasswd_rule_is_written(self):
        for i in self.ins:
            self.assertNotIn("NOPASSWD", i, i)

    def test_purge_comes_after_every_install(self):
        body = " ".join(self.runs())
        self.assertLess(body.rfind("apt-get install"), body.find("apt-get purge -y sudo"))

    def test_build_fails_if_sudo_remains(self):
        body = " ".join(self.runs())
        self.assertIn("if command -v sudo; then", body)
        self.assertIn("RUN /usr/local/bin/determinity-selftest --strict", self.ins)

    def test_runs_as_developer_with_selftest_entrypoint(self):
        users = [i for i in self.ins if i.startswith("USER ")]
        self.assertEqual(users[-1], "USER developer")
        self.assertIn('ENTRYPOINT ["/usr/local/bin/determinity-entry"]', self.ins)
        self.assertIn('CMD ["/app/startup.sh"]', self.ins)
        self.assertTrue(any(i.startswith("COPY --chown=root:root determinity-selftest determinity-entry") for i in self.ins))
        self.assertIn("RUN chmod 0555 /usr/local/bin/determinity-selftest /usr/local/bin/determinity-entry", self.ins)

    def test_policy_files_written_at_build_time(self):
        body = " ".join(self.runs())
        self.assertIn("write-runtime-config.py", body)
        self.assertIn("write-routing-env.py", body)
        self.assertIn('HTTPS_PROXY="${EGRESS_PROXY}"', body)

    def test_model_gateway_pins_bedrock_at_build_time(self):
        body = " ".join(self.runs())
        self.assertIn('ANTHROPIC_BEDROCK_BASE_URL="${MODEL_GATEWAY_URL}"', body)
        self.assertIn("61-model-gateway.json", body)
        self.assertIn("MODEL_GATEWAY_REGION is required with MODEL_GATEWAY_URL", body)
        for name in ("CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_SKIP_BEDROCK_AUTH", "AWS_REGION", "0o444"):
            self.assertIn(name, body)
        self.assertIn('ARG MODEL_GATEWAY_URL=""', self.ins)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", self.text)
        self.assertNotIn("AWS_BEARER_TOKEN_BEDROCK", self.text)
        no_proxy = [i for i in self.ins if i.startswith("ARG EGRESS_NO_PROXY=")][0]
        self.assertIn("172.28.255.251", no_proxy)

    def test_no_secrets_or_internal_hosts(self):
        for pat in (r"sk-[A-Za-z0-9]", r"ghp_", r"\b10\.\d+\.\d+\.\d+", r"192\.168\."):
            self.assertNotRegex(self.text, pat)


class SelfTest(unittest.TestCase):
    def setUp(self):
        self.bin = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.bin, True)

    def run_selftest(self, uid="1000", sudo=None, find_out="", *args):
        fake(self.bin, "id", 'echo "%s"' % uid if uid is not None else "exit 1")
        if sudo is not None:
            fake(self.bin, "sudo", "exit %d" % sudo)
        fake(self.bin, "find", 'printf "%s"' % find_out)
        return subprocess.run(["/bin/sh", SELFTEST] + list(args), env={"PATH": self.bin},
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def test_non_root_without_sudo_passes(self):
        r = self.run_selftest("1000", None)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("ok (uid 1000", r.stdout)

    def test_root_fails(self):
        r = self.run_selftest("0", None)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("uid 0", r.stdout)

    def test_unreadable_uid_fails(self):
        self.assertEqual(self.run_selftest(None, None).returncode, 1)
        self.assertEqual(self.run_selftest("abc", None).returncode, 1)

    def test_passwordless_sudo_fails(self):
        r = self.run_selftest("1000", 0)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("passwordless sudo works", r.stdout)

    def test_sudo_that_needs_a_password_passes_with_a_note(self):
        r = self.run_selftest("1000", 1)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("refuses without a password", r.stdout)

    def test_root_checked_before_sudo(self):
        self.assertEqual(self.run_selftest("0", 0).returncode, 1)

    def test_strict_setuid(self):
        self.assertEqual(self.run_selftest("1000", None, "/usr/bin/su\n", "--strict").returncode, 3)
        r = self.run_selftest("1000", None, "", "--strict")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("no setuid files", r.stdout)

    def test_strict_without_find_fails(self):
        os.remove(os.path.join(self.bin, "find")) if os.path.exists(os.path.join(self.bin, "find")) else None
        fake(self.bin, "id", 'echo 1000')
        r = subprocess.run(["/bin/sh", SELFTEST, "--strict"], env={"PATH": self.bin}, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
        self.assertEqual(r.returncode, 3, r.stdout)

    def test_usage(self):
        self.assertEqual(self.run_selftest("1000", None, "", "--bogus").returncode, 64)


class Entry(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        shutil.copy(ENTRY, self.d)
        self.entry = os.path.join(self.d, "determinity-entry")
        os.chmod(self.entry, 0o755)

    def selftest(self, rc):
        fake(self.d, "determinity-selftest", "echo selftest-ran; exit %d" % rc)

    def test_runs_command_after_passing_selftest(self):
        self.selftest(0)
        r = subprocess.run([self.entry, "/bin/echo", "agent-started"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(r.stdout.split(), ["selftest-ran", "agent-started"])

    def test_refuses_to_start_when_selftest_fails(self):
        self.selftest(2)
        r = subprocess.run([self.entry, "/bin/echo", "agent-started"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(r.returncode, 78, r.stdout)
        self.assertNotIn("agent-started", r.stdout)

    def test_selftest_path_ignores_environment(self):
        self.selftest(2)
        evil = fake(self.d, "evil", "exit 0")
        r = subprocess.run([self.entry, "/bin/true"], env={"PATH": "/usr/bin:/bin", "DETERMINITY_SELFTEST": evil},
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(r.returncode, 78)


class BuildScript(unittest.TestCase):
    def setUp(self):
        self.bin = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.bin, True)
        self.log = os.path.join(self.bin, "docker.log")
        fake(self.bin, "docker", r'''
echo "$*" >> "%s"
prev=""
for a in "$@"; do
  if [ "$prev" = "--iidfile" ]; then echo "sha256:1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff" > "$a"; fi
  prev=$a
done
case "$1 $2" in
  "image inspect") case "$*" in *hardened*) echo "";; *) echo "sha256:abcdefabcdef0123456789";; esac ;;
esac
exit 0''' % self.log)
        self.env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"])

    def build(self, *args):
        return subprocess.run(["bash", BUILD] + list(args), env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def calls(self):
        return slurp(self.log).splitlines() if os.path.exists(self.log) else []

    def test_default_build_tags_and_checks(self):
        r = self.build()
        self.assertEqual(r.returncode, 0, r.stdout)
        c = self.calls()
        self.assertTrue(c[0].startswith("build --pull --iidfile"), c)
        self.assertIn("BASE_TAG=v1.1.0-rc1", c[0])
        self.assertIn("-t trinity-agent-base:v1.1.0-rc1-determinity", c[0])
        self.assertIn("determinity-selftest trinity-agent-base:v1.1.0-rc1-determinity --strict", c[1])
        self.assertIn("! command -v sudo", c[2])
        self.assertIn("image id: sha256:1111222233334444", r.stdout)
        self.assertFalse(any(x.startswith("tag ") for x in c))

    def test_local_base_image_is_not_pulled(self):
        r = self.build("--base-image", "trinity-agent-base", "--base-tag", "v1.1.0-rc1")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertTrue(self.calls()[0].startswith("build --iidfile"), self.calls())

    def test_no_pull_flag(self):
        r = self.build("--no-pull")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("--pull", self.calls()[0])

    def test_dockerfile_forces_sudo_removal(self):
        # Debian's sudo prerm refuses removal without SUDO_FORCE_REMOVE=yes
        # ("Refusing to remove sudo."), which failed the first real build.
        self.assertIn("SUDO_FORCE_REMOVE=yes apt-get purge -y sudo", slurp(os.path.join(os.path.dirname(BUILD), "Dockerfile")))

    def test_unknown_base_tag_refused_unless_forced(self):
        r = self.build("--base-tag", "v9.9.9")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("not a tested version", r.stdout)
        self.assertEqual(self.calls(), [])
        r = self.build("--base-tag", "v9.9.9", "--force")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("BASE_TAG=v9.9.9", self.calls()[0])

    def test_bad_tag_characters_refused(self):
        self.assertEqual(self.build("--base-tag", "v1;rm -rf /").returncode, 2)

    def test_as_latest_keeps_the_stock_image(self):
        r = self.build("--as-latest")
        self.assertEqual(r.returncode, 0, r.stdout)
        tags = [x for x in self.calls() if x.startswith("tag ")]
        self.assertEqual(tags, ["tag trinity-agent-base:latest trinity-agent-base:stock-abcdefabcdef",
                                "tag trinity-agent-base:v1.1.0-rc1-determinity trinity-agent-base:latest"])

    def test_dry_run_runs_nothing(self):
        r = self.build("--dry-run", "--as-latest")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(self.calls(), [])
        self.assertIn("+ docker build", r.stdout)

    def test_browser_profile_bakes_chrome_libraries(self):
        r = self.build("--profile", "browser")
        self.assertEqual(r.returncode, 0, r.stdout)
        c = self.calls()[0]
        self.assertIn("PROFILES=browser", c)
        for lib in ("libnss3", "libglib2.0-0", "libgbm1", "libasound2"):
            self.assertIn(lib, c)

    def test_k8s_profile_sets_kubectl_unless_given(self):
        r = self.build("--profile", "k8s")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("KUBECTL_VERSION=v1.30.5", self.calls()[0])
        os.remove(self.log)
        r = self.build("--profile", "k8s", "--build-arg", "KUBECTL_VERSION=v1.31.4")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("KUBECTL_VERSION=v1.31.4", self.calls()[0])
        self.assertNotIn("v1.30.5", self.calls()[0])

    def test_unknown_profile_refused_before_building(self):
        r = self.build("--profile", "gpu")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("unknown --profile", r.stdout)
        self.assertEqual(self.calls(), [])

    def test_profiles_never_replace_the_default_packages(self):
        df = slurp(os.path.join(os.path.dirname(BUILD), "Dockerfile"))
        self.assertIn("${EXTRA_APT_PACKAGES} ${PROFILE_APT_PACKAGES}", df)

    def test_record(self):
        rec = os.path.join(self.bin, "rec.json")
        r = self.build("--record", rec)
        self.assertEqual(r.returncode, 0, r.stdout)
        data = json.loads(slurp(rec))
        self.assertEqual(data["base"], "ghcr.io/abilityai/trinity-agent-base:v1.1.0-rc1")
        self.assertTrue(data["image_id"].startswith("sha256:"))


if __name__ == "__main__":
    unittest.main()
