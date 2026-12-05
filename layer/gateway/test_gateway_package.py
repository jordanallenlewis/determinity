#!/usr/bin/env python3
"""Packaging of gateway v2: the container image and compose file keep the gateway non-root and its credentials in
a volume only it can read; gateway-secret writes them with mode 0600; --check validates the example configs.
Run: python3 test_gateway_package.py"""
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def slurp(name):
    with open(os.path.join(HERE, name)) as fh:
        return fh.read()


class Image(unittest.TestCase):
    def test_dockerfile(self):
        d = slurp("Dockerfile")
        self.assertRegex(d, r"(?m)^USER 10001:10001$")
        self.assertNotRegex(d, r"(?m)^USER (root|0)")
        self.assertIn('ENTRYPOINT ["python3", "-I", "/opt/determinity/gateway/gateway.py"]', d)
        self.assertIn("GATEWAY_STRICT_CREDS=1", d)
        self.assertIn("GATEWAY_AUDIT=/var/lib/determinity/gateway/audit.jsonl", d)
        self.assertIn("KUBECTL_SHA256 is required", d)
        for src in re.findall(r"(layer/gateway/[\w.]+|lib/audit\.py)", d):
            self.assertTrue(os.path.exists(os.path.join(REPO, src)), src)
        for mod in ("gw_exec.py", "gw_filters.py", "gw_kubectl.py", "gw_predicates.py", "gw_schema.py", "gw_sql.py", "actions.schema.json", "acl.schema.json"):
            self.assertIn("layer/gateway/" + mod, d)

    def test_compose(self):
        c = slurp("docker-compose.gateway.yml")
        for needle in ('user: "10001:10001"', "read_only: true", "cap_drop: [ALL]", '"no-new-privileges:true"',
                       "determinity-gateway-creds:/run/determinity-creds:ro", "./etc:/etc/determinity/gateway:ro",
                       "GATEWAY_IDENTITY: token+source_ip", "GATEWAY_DISABLE: /run/determinity-switch/gateway.disable",
                       "/etc/determinity}:/run/determinity-switch:ro", "GATEWAY_SELF_PRINCIPALS: ${GATEWAY_SELF_PRINCIPALS:?"):
            self.assertIn(needle, c)
        self.assertNotIn("privileged", c)
        self.assertNotIn("docker.sock", c)


class Secret(unittest.TestCase):
    S = os.path.join(HERE, "gateway-secret")

    def run_s(self, *a):
        return subprocess.run(["bash", self.S] + list(a), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              universal_newlines=True, stdin=subprocess.DEVNULL)

    def test_put_dry_run(self):
        r = self.run_s("put", "gitlab-token", "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout)
        for needle in ("--network none", "--read-only", "--cap-drop ALL", "determinity-gateway-creds:/creds",
                       "chmod\\ 0600", "chown\\ 10001:10001", "gitlab-token"):
            self.assertIn(needle, r.stdout)

    def test_bad_names(self):
        for bad in ("../x", "a;b", "", "-x", "a" * 70):
            self.assertEqual(self.run_s("put", bad, "--dry-run").returncode, 2, bad)

    def test_syntax_and_exec_bit(self):
        self.assertEqual(subprocess.run(["bash", "-n", self.S]).returncode, 0)
        self.assertTrue(os.access(self.S, os.X_OK))
        self.assertTrue(os.access(os.path.join(HERE, "bin", "gw"), os.X_OK))


class CheckCli(unittest.TestCase):
    def run_check(self, mode=0o600):
        d = tempfile.mkdtemp()
        creds = os.path.join(d, "creds")
        os.mkdir(creds, 0o700)
        for ref in ("kubeconfig", "kubeconfig-write", "sql-token", "gitlab-token", "gitlab-note-token", "jira-basic"):
            p = os.path.join(creds, ref)
            with open(p, "w") as fh:
                fh.write("placeholder")
            os.chmod(p, mode)
        tokens = os.path.join(d, "tokens")
        with open(tokens, "w") as fh:
            fh.write("%s  ops-agent\n" % ("0" * 64))
        env = dict(os.environ, GATEWAY_ACTIONS=os.path.join(HERE, "actions.example.json"),
                   GATEWAY_ACL=os.path.join(HERE, "acl.example.json"), GATEWAY_TOKENS=tokens, GATEWAY_CREDS=creds,
                   GATEWAY_SELF_PRINCIPALS="gateway-user-id,gateway@example.com", GATEWAY_AUDIT=os.path.join(d, "a.jsonl"))
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "gateway.py"), "--check"], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)

    def test_examples_pass(self):
        r = self.run_check()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("actions: 8 (3 exec, 2 write)", r.stdout)

    def test_loose_modes_fail(self):
        r = self.run_check(0o640)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("must be 0600", r.stdout)

    def test_examples_use_placeholder_hosts_only(self):
        text = slurp("actions.example.json") + slurp("acl.example.json")
        for host in re.findall(r"https?://([^/\"]+)", text):
            self.assertTrue(host.endswith("example.com"), host)


if __name__ == "__main__":
    unittest.main()
