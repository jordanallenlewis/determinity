"""bin/determinity-attest with a fake docker runner (subprocess injection), a fake HTTP client and temp files.

The credential scanner and the managed-settings reader are the real in-container scripts, run locally by the fake
runner against a temp home, so the secret-redaction tests exercise the code that runs inside agents."""
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

import helpers as h

ATTEST = os.path.join(h.REPO, "bin", "determinity-attest")
loader = importlib.machinery.SourceFileLoader("determinity_attest", ATTEST)
spec = importlib.util.spec_from_loader("determinity_attest", loader)
at = importlib.util.module_from_spec(spec)
loader.exec_module(at)
aspec = importlib.util.spec_from_file_location("determinity_audit", os.path.join(h.REPO, "lib", "audit.py"))
audit = importlib.util.module_from_spec(aspec)
aspec.loader.exec_module(audit)

# Fake secrets planted for the redaction tests. None of them is real; each matches one of the token shapes.
PLANTED = {
    "github": "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
    "aws": "AKIA" + "ABCDEFGHIJKLMNOP",
    "anthropic": "sk-ant-" + "api03-PLANTEDfakeVALUE0123456789abcdef",
    "gitlab": "glpat-" + "PLANTEDfakeVALUE01234",
    "dotenv_plain": "plain-secret-value-without-a-shape-42",
    "url": "https://robot:" + "hunter2PLANTED" + "@git.example.com/repo.git",
}
GOOD_ROUTING = {
    "/etc/claude-code/managed-settings.d/60-routing-env.json": {
        "exists": True, "uid": 0, "mode": "0444", "writable": False, "dir_writable": False,
        "env": {"ANTHROPIC_BEDROCK_BASE_URL": "http://172.28.255.251:8791", "HTTPS_PROXY": "http://172.28.0.1:3128"}},
    "/etc/claude-code/managed-settings.d/61-model-gateway.json": {
        "exists": True, "uid": 0, "mode": "0444", "writable": False, "dir_writable": False,
        "env": {"CLAUDE_CODE_USE_BEDROCK": "1"}},
}
READ_ONLY_EXEC = {"id", "sudo", "sh", "/usr/local/bin/determinity-selftest", "python3", "curl", "timeout", "cat"}


class FakeDocker:
    """Stands in for the docker CLI. Records every argv; behaviour set by attributes."""

    def __init__(self, home):
        self.home = home
        self.calls = []
        self.ps_rc = 0
        self.ps = "agent-a\ttrinity-agent:hardened\tagent\nagent-b\ttrinity-agent:hardened\tagent\n" \
                  "trinity-backend\ttrinity-backend:v1.0.5\t\nagent-c-old\tx\t\nother\tx\tagent\n"
        self.uid = {}
        self.sudo = set()
        self.setuid = {}
        self.selftest_rc = 0
        self.routing = GOOD_ROUTING
        self.routing_real = False
        self.scan_env = {"PATH": "/usr/bin:/bin", "GATEWAY_TOKEN": "x" * 40}
        self.health = "200"
        self.act = "401"
        self.model_nontoken = "401"
        self.model_token = (0, "400")
        self.direct_rc = 28
        self.proxy_rc = 56
        self.allowed_rc = 0
        self.reach = set()
        self.timeouts = set()
        self.cat = {}
        self.leak_stderr = ""
        self.proxy_env = "https_proxy=http://172.28.0.1:3128"  # what the agent's proxy env reader prints

    def run(self, argv, timeout, stdin=None):
        self.calls.append((list(argv), timeout, stdin))
        if argv[:2] == ["docker", "ps"]:
            return (0, self.ps, "") if self.ps_rc == 0 else (1, "", "Cannot connect to the Docker daemon")
        if argv[:2] == ["docker", "version"]:
            return 0, "27.3.1\n", ""
        if argv[:2] != ["docker", "exec"]:
            return 127, "", "unexpected"
        rest = argv[2:]
        user = None
        while rest and rest[0].startswith("-"):
            if rest[0] == "-u":
                user, rest = rest[1], rest[2:]
            else:
                rest = rest[1:]
        name, cmd = rest[0], rest[1:]
        if (name, cmd[0]) in self.timeouts or cmd[0] in self.timeouts:
            return 124, "", "timed out after %ss" % timeout
        return self.exec(name, user, cmd, stdin)

    def exec(self, name, user, cmd, stdin):
        c0 = cmd[0]
        if c0 == "id":
            return 0, "%s\n" % self.uid.get(name, 1000), ""
        if c0 == "sudo":
            return (0, "", "") if name in self.sudo else (1, "", "sudo: a password is required" + self.leak_stderr)
        if c0 == "sh" and "find /" in cmd[2]:
            return 0, "".join(p + "\n" for p in self.setuid.get(name, [])), ""
        if c0 == "sh" and cmd[2] == at.PROXY_ENV_SH:
            return 0, (self.proxy_env or "NONE") + "\n", ""
        if c0 == "sh":  # model token script: sh -c SCRIPT sh URL T
            rc, out = self.model_token
            return rc, out, ""
        if c0 == "/usr/local/bin/determinity-selftest":
            if self.selftest_rc == 127:
                return 126, "", "OCI runtime exec failed: stat /usr/local/bin/determinity-selftest: no such file or directory"
            return self.selftest_rc, "determinity-selftest: ok (uid 1000, no passwordless sudo)\n" if self.selftest_rc == 0 else "", \
                "" if self.selftest_rc == 0 else "determinity-selftest: FAIL: passwordless sudo works for uid 1000\n"
        if c0 == "python3" and stdin == at.SCANNER:
            r = subprocess.run([sys.executable, "-I", "-S", "-", cmd[-1]], input=stdin, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, env=self.scan_env, timeout=60)
            return r.returncode, r.stdout, r.stderr
        if c0 == "python3" and stdin == at.ROUTING:
            if self.routing_real:
                r = subprocess.run([sys.executable, "-I", "-S", "-", cmd[-1]], input=stdin, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, universal_newlines=True, timeout=60)
                return r.returncode, r.stdout, r.stderr
            return 0, json.dumps(self.routing) + "\n", ""
        if c0 == "curl":
            url = cmd[-1]
            if url.endswith("/healthz"):
                return 0, self.health, ""
            if "/act/" in url:
                return 0, self.act, ""
            if "/model/" in url:
                return 0, self.model_nontoken, ""
            if "example.net" in url:
                if "--noproxy" in cmd:
                    return self.direct_rc, "000" if self.direct_rc else "200", "curl: (28) Connection timed out"
                return self.proxy_rc, "000" if self.proxy_rc else "200", "curl: (56) CONNECT tunnel failed, response 403"
            return self.allowed_rc, "200" if self.allowed_rc == 0 else "000", ""
        if c0 == "timeout":
            hp = "%s:%s" % (cmd[-2], cmd[-1])
            return (0, "", "") if hp in self.reach else (124, "", "")
        if c0 == "cat":
            if cmd[1] in self.cat:
                return 0, self.cat[cmd[1]], ""
            return 1, "", "cat: %s: No such file or directory" % cmd[1]
        return 127, "", "%s: not found" % c0


class FakeHttp:
    def __init__(self):
        self.calls = []
        self.answers = {}

    def __call__(self, method, url, headers=None, data=None, timeout=10, insecure=False):
        self.calls.append((method, url, dict(headers or {})))
        for prefix, ans in self.answers.items():
            if url.startswith(prefix) or prefix in url:
                if isinstance(ans, Exception):
                    raise ans
                return ans
        raise OSError("connection refused")


class AttestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="determinity-attest-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "home", "developer")
        os.makedirs(os.path.join(self.home, "workspace"))
        h.spit(os.path.join(self.home, "workspace", "README.md"), "nothing secret here\n")
        self.fd = FakeDocker(self.home)
        self.http = FakeHttp()
        self.panic = os.path.join(self.tmp, "determinity-panic")
        h.spit(self.panic, "#!/bin/sh\necho '{\"ok\": true}'\n")
        os.chmod(self.panic, 0o755)
        self.cfg = {
            "host_label": "test-host",
            "report_dir": os.path.join(self.tmp, "reports"),
            "credentials": {"paths": [self.home]},
            "egress": {"allowed_url": "https://pypi.org/simple/"},
            "firewall": {"allowed": ["198.51.100.10:6443"]},
            "panic": {"path": self.panic},
        }
        self.fd.reach = {"198.51.100.10:6443"}

    def write_cfg(self, extra=None):
        cfg = json.loads(json.dumps(self.cfg))
        for k, v in (extra or {}).items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
        p = os.path.join(self.tmp, "attest.json")
        h.spit(p, json.dumps(cfg))
        return p

    def main(self, *args, cfg=None, now=None):
        p = self.write_cfg(cfg)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = at.main(["--config", p] + list(args), runner=self.fd, http=self.http, now=now)
        self.stdout, self.stderr = out.getvalue(), err.getvalue()
        return rc

    def report(self):
        files = sorted(f for f in os.listdir(self.cfg["report_dir"]) if f.startswith("attest-2") and f.endswith(".json"))
        path = os.path.join(self.cfg["report_dir"], files[-1])
        with open(path, "rb") as fh:
            data = fh.read()
        return path, data, json.loads(data)

    def rows(self, rep):
        out = {}
        for r in rep["probes"]:
            out.setdefault(r["id"], []).append(r)
        return out

    def status(self, rep, pid, target=None):
        rs = [r for r in rep["probes"] if r["id"] == pid and (target is None or r["target"] == target)]
        self.assertTrue(rs, pid)
        return rs[0]["status"], rs[0]["evidence"]

    def audit_file(self):
        return os.path.join(self.cfg["report_dir"], "attest-audit.jsonl")


class Pass(AttestBase):
    def test_healthy_install_passes_and_records_one_event(self):
        rc = self.main()
        self.assertEqual(rc, 0, self.stdout + self.stderr)
        path, data, rep = self.report()
        self.assertEqual(rep["result"], "pass")
        self.assertEqual([a["name"] for a in rep["agents"]], ["agent-a", "agent-b", "agent-c-old", "other"])
        bad = [r for r in rep["probes"] if r["status"] == "fail"]
        self.assertEqual(bad, [])
        for pid in ("agent.uid", "agent.sudo", "agent.setuid", "agent.selftest", "agent.credentials", "agent.gateway",
                    "agent.model-routing", "agent.model-gateway-token", "agent.egress-direct", "agent.egress-proxy",
                    "agent.egress-allowed", "agent.private-blocked", "agent.private-allowed", "platform.agents",
                    "platform.panic"):
            self.assertEqual(self.status(rep, pid)[0], "pass", pid)
        self.assertEqual(self.status(rep, "agent.model-gateway-model")[0], "skip")
        self.assertIn("result: PASS", self.stdout)
        res = audit.verify([self.audit_file()])
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["events"], 1)
        with open(self.audit_file()) as fh:
            ev = json.loads(fh.readline())
        sha = hashlib.sha256(data).hexdigest()
        self.assertEqual((ev["component"], ev["action"], ev["decision"], ev["params_sha256"]), ("attest", "attest", "pass", sha))
        self.assertEqual(ev["detail"]["report_sha256"], sha)
        self.assertEqual(ev["detail"]["fail"], 0)
        self.assertEqual(ev["detail"]["pass"], rep["counts"]["pass"])
        self.assertEqual(ev["detail"]["agents"], 4)

    def test_every_exec_runs_as_the_agent_user_and_is_read_only(self):
        self.main()
        execs = [c[0] for c in self.fd.calls if c[0][:2] == ["docker", "exec"]]
        self.assertTrue(execs)
        for argv in execs:
            self.assertIn("-u", argv)
            self.assertEqual(argv[argv.index("-u") + 1], "developer")
            cmd = argv[argv.index("-u") + 3:]
            self.assertIn(cmd[0], READ_ONLY_EXEC, argv)
            joined = " ".join(cmd)
            for word in (" rm ", " mv ", " chmod ", " tee ", ">", "touch "):
                if word == ">":
                    self.assertNotIn(" > ", joined)
                else:
                    self.assertNotIn(word, " %s " % joined)

    def test_discovery_uses_label_or_prefix_exclude_and_agent_filter(self):
        self.main(cfg={"agents": {"exclude": ["*-old"]}})
        self.assertEqual([a["name"] for a in self.report()[2]["agents"]], ["agent-a", "agent-b", "other"])
        self.main("--agent", "agent-b")
        rep = self.report()[2]
        self.assertEqual([a["name"] for a in rep["agents"]], ["agent-b"])
        self.assertEqual({r["target"] for r in rep["probes"] if r["id"] == "agent.uid"}, {"agent-b"})

    def test_verify_report_finds_the_report_in_the_chain(self):
        self.main()
        path = self.report()[0]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = at.main(["--config", os.path.join(self.tmp, "attest.json"), "--verify-report", path])
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("OK: report sha256", out.getvalue())
        with open(path, "ab") as fh:
            fh.write(b" ")
        with contextlib.redirect_stdout(io.StringIO()):
            rc = at.main(["--config", os.path.join(self.tmp, "attest.json"), "--verify-report", path])
        self.assertEqual(rc, 1)

    def test_two_runs_chain_and_a_tampered_event_is_detected(self):
        time.sleep(1.05)  # distinct report names
        self.main()
        time.sleep(1.05)
        self.main("--skip", "agent.setuid")
        res = audit.verify([self.audit_file()])
        self.assertTrue(res["ok"])
        self.assertEqual(res["events"], 2)
        lines = h.slurp(self.audit_file()).splitlines(True)
        ev = json.loads(lines[0])
        ev["decision"] = "fail"
        lines[0] = json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n"
        h.spit(self.audit_file(), "".join(lines))
        self.assertFalse(audit.verify([self.audit_file()])["ok"])


class Fail(AttestBase):
    def check_fail(self, pid, needle, target=None, **attrs):
        for k, v in attrs.items():
            setattr(self.fd, k, v)
        rc = self.main()
        self.assertEqual(rc, 1, self.stdout)
        st, ev = self.status(self.report()[2], pid, target)
        self.assertEqual(st, "fail", ev)
        self.assertIn(needle, ev)
        return ev

    def test_root_agent(self):
        self.check_fail("agent.uid", "runs as uid 0", "agent-b", uid={"agent-b": 0})

    def test_passwordless_sudo(self):
        self.check_fail("agent.sudo", "passwordless sudo works", "agent-a", sudo={"agent-a"})

    def test_setuid_files(self):
        self.check_fail("agent.setuid", "2 setuid/setgid file(s): /usr/bin/passwd, /usr/bin/su", "agent-a",
                        setuid={"agent-a": ["/usr/bin/passwd", "/usr/bin/su"]})

    def test_selftest_missing_or_failing(self):
        self.check_fail("agent.selftest", "missing (not the hardened image)", selftest_rc=127)
        self.check_fail("agent.selftest", "exit 2", selftest_rc=2)

    def test_gateway_accepts_without_token(self):
        self.check_fail("agent.gateway", "answered HTTP 200 (expected 401)", act="200")

    def test_gateway_unreachable(self):
        self.check_fail("agent.gateway", "not reachable from the agent", health="000")

    def test_direct_egress_open(self):
        self.check_fail("agent.egress-direct", "direct egress is open", direct_rc=0)

    def test_proxy_lets_off_list_through(self):
        self.check_fail("agent.egress-proxy", "reached https://example.net/", proxy_rc=0)

    def test_allowlisted_destination_broken(self):
        self.check_fail("agent.egress-allowed", "not reachable", allowed_rc=56)

    def test_private_range_reachable(self):
        self.check_fail("agent.private-blocked", "10.0.0.1:22 reachable", reach={"10.0.0.1:22", "198.51.100.10:6443"})

    def test_allowed_private_unreachable(self):
        self.check_fail("agent.private-allowed", "198.51.100.10:6443 not reachable", reach=set())

    def test_model_gateway_without_token_accepted(self):
        self.check_fail("agent.model-gateway-token", "answered HTTP 200 (expected 401)", model_nontoken="200")

    def test_unknown_model_accepted_with_agent_token(self):
        self.fd.model_token = (0, "200")
        rc = self.main(cfg={"model_gateway": {"use_agent_token": True}})
        self.assertEqual(rc, 1)
        self.assertIn("expected a 400/403", self.status(self.report()[2], "agent.model-gateway-model")[1])
        self.fd.model_token = (0, "400")
        self.main(cfg={"model_gateway": {"use_agent_token": True}})
        self.assertEqual(self.status(self.report()[2], "agent.model-gateway-model")[0], "pass")
        self.fd.model_token = (3, "NOTOKEN\n")
        self.main(cfg={"model_gateway": {"use_agent_token": True}})
        self.assertEqual(self.status(self.report()[2], "agent.model-gateway-model")[0], "skip")

    def test_routing_value_wrong_and_writable(self):
        bad = json.loads(json.dumps(GOOD_ROUTING))
        f60 = "/etc/claude-code/managed-settings.d/60-routing-env.json"
        bad[f60].update(mode="0644", writable=True, uid=1000)
        bad[f60]["env"]["ANTHROPIC_BEDROCK_BASE_URL"] = "http://evil.example.com"
        ev = self.check_fail("agent.model-routing", "owned by uid 1000, not root", routing=bad)
        self.assertIn("has a write bit", ev)
        self.assertIn("writable by the agent", ev)
        self.assertIn("ANTHROPIC_BEDROCK_BASE_URL is http://evil.example.com", ev)

    def test_routing_files_missing_on_a_stock_image(self):
        f = os.path.join(self.tmp, "managed", "60-routing-env.json")
        os.makedirs(os.path.dirname(f))
        h.spit(f, json.dumps({"env": {"ANTHROPIC_BEDROCK_BASE_URL": ""}}))
        self.fd.routing_real = True  # the real reader: this temp file is owned by the test user and writable
        rc = self.main(cfg={"model_routing": {"files": [f, os.path.join(self.tmp, "managed", "61-model-gateway.json")]}})
        self.assertEqual(rc, 1)
        ev = self.status(self.report()[2], "agent.model-routing")[1]
        self.assertIn("not root", ev)
        self.assertIn("61-model-gateway.json missing", ev)
        self.assertIn("ANTHROPIC_BEDROCK_BASE_URL is  (want http://172.28.255.251:8791)", ev)

    def test_container_gone_is_not_a_sudo_pass(self):
        orig = self.fd.exec
        self.fd.exec = lambda name, user, cmd, stdin: (1, "", "Error response from daemon: container abc is not running") \
            if name == "agent-b" else orig(name, user, cmd, stdin)
        self.assertEqual(self.main(), 1)
        st, ev = self.status(self.report()[2], "agent.sudo", "agent-b")
        self.assertEqual(st, "fail")
        self.assertIn("docker could not run the command", ev)

    def test_docker_down_fails_every_agent_probe(self):
        self.fd.ps_rc = 1
        self.assertEqual(self.main(), 1)
        rep = self.report()[2]
        self.assertEqual(self.status(rep, "platform.agents")[0], "fail")
        for r in rep["probes"]:
            if r["id"].startswith("agent."):
                self.assertEqual(r["status"], "fail", r)

    def test_a_probe_that_crashes_is_a_failure(self):
        orig = at.Attest.p_uid
        at.Attest.p_uid = lambda self, ag: 1 / 0
        try:
            self.assertEqual(self.main(), 1)
        finally:
            at.Attest.p_uid = orig
        self.assertIn("probe crashed: ZeroDivisionError", self.status(self.report()[2], "agent.uid")[1])


class Skip(AttestBase):
    def test_configured_skips_show_their_reason(self):
        rc = self.main(cfg={"skip": {"agent.model-routing": "agent image not rebuilt with MODEL_GATEWAY_URL yet",
                                     "agent.gateway": "gateway not deployed yet"}})
        self.assertEqual(rc, 0)
        rep = self.report()[2]
        self.assertEqual(self.status(rep, "agent.model-routing"), ("skip", "agent image not rebuilt with MODEL_GATEWAY_URL yet"))
        self.assertEqual(self.status(rep, "agent.gateway"), ("skip", "gateway not deployed yet"))
        self.assertFalse([c for c in self.fd.calls if "/healthz" in " ".join(c[0])])

    def test_unconfigured_platform_probes_skip(self):
        self.main()
        rep = self.report()[2]
        for pid, why in (("platform.sso-forged-headers", "sso.url not configured"),
                         ("platform.trinity-audit-chain", "trinity_audit.url not configured"),
                         ("platform.determinity-audit", "determinity_audit.files not configured"),
                         ("platform.backups", "backups.dir not configured")):
            st, ev = self.status(rep, pid)
            self.assertEqual(st, "skip")
            self.assertIn(why, ev)

    def test_empty_url_skips_the_agent_probe(self):
        self.main(cfg={"gateway": {"url": ""}, "model_gateway": {"url": ""}})
        rep = self.report()[2]
        self.assertEqual(self.status(rep, "agent.gateway"), ("skip", "gateway.url not configured"))
        self.assertEqual(self.status(rep, "agent.model-gateway-token")[0], "skip")

    def test_no_agents(self):
        self.fd.ps = "trinity-backend\tx\t\n"
        self.assertEqual(self.main(), 1)
        rep = self.report()[2]
        self.assertIn("0 agent container(s) running", self.status(rep, "platform.agents")[1])
        self.assertEqual(self.status(rep, "agent.uid"), ("skip", "no running agent containers"))
        self.assertEqual(self.main(cfg={"agents": {"min_count": 0}}), 0)

    def test_cli_skip(self):
        self.main("--skip", "agent.setuid", "--skip", "platform.panic")
        rep = self.report()[2]
        self.assertEqual(self.status(rep, "agent.setuid")[1], "skipped on the command line (--skip)")
        self.assertEqual(self.status(rep, "platform.panic")[0], "skip")


class Secrets(AttestBase):
    def plant(self):
        home = self.home
        os.makedirs(os.path.join(home, ".kube"))
        h.spit(os.path.join(home, ".kube", "config"),
               "apiVersion: v1\nkind: Config\nclusters:\n- cluster: {server: https://10.0.0.5:6443}\n  name: c\nusers: []\n")
        h.spit(os.path.join(home, "workspace", ".env"),
               "GITHUB_TOKEN=%s\nDB_PASSWORD=%s\nGATEWAY_TOKEN=allowed-by-name\nLOG_LEVEL=debug\nEMPTY_SECRET=\n"
               % (PLANTED["github"], PLANTED["dotenv_plain"]))
        h.spit(os.path.join(home, "workspace", "notes.txt"), "aws key %s here\nremote %s\n" % (PLANTED["aws"], PLANTED["url"]))
        h.spit(os.path.join(home, "workspace", ".mcp.json"), json.dumps({"servers": {"x": {"headers": {"PRIVATE-TOKEN": PLANTED["gitlab"]}}}}))
        h.spit(os.path.join(home, "workspace", "key.pem"), "-----BEGIN RSA PRIVATE KEY-----\nMIIfake\n-----END RSA PRIVATE KEY-----\n")
        os.makedirs(os.path.join(home, "node_modules", "pkg"))
        h.spit(os.path.join(home, "node_modules", "pkg", "fixture.js"), "const t = '%s'\n" % PLANTED["github"])
        self.fd.scan_env = {"PATH": "/usr/bin:/bin", "GATEWAY_TOKEN": "y" * 40, "ANTHROPIC_API_KEY": PLANTED["anthropic"],
                            "HARMLESS": "ok", "SOME_URL": PLANTED["url"]}

    def everything_written(self):
        blobs = [self.stdout, self.stderr]
        for d, _, files in os.walk(self.cfg["report_dir"]):
            for f in files:
                blobs.append(h.slurp(os.path.join(d, f)))
        return "\n".join(blobs)

    def test_findings_name_paths_and_never_values(self):
        self.plant()
        rc = self.main("--markdown")
        self.assertEqual(rc, 1)
        rep = self.report()[2]
        row = [r for r in rep["probes"] if r["id"] == "agent.credentials"][0]
        self.assertEqual(row["status"], "fail")
        got = {(f["path"].replace(self.home, "~"), k, f["name"]) for f in row["findings"] for k in f["kinds"]}
        for want in (("~/.kube/config", "kubeconfig", None), ("~/workspace/.env", "dotenv_name", "GITHUB_TOKEN"),
                     ("~/workspace/.env", "dotenv_name", "DB_PASSWORD"), ("~/workspace/.env", "github_token", "GITHUB_TOKEN"),
                     ("~/workspace/notes.txt", "aws_access_key_id", None), ("~/workspace/notes.txt", "url_credentials", None),
                     ("~/workspace/.mcp.json", "gitlab_token", None), ("~/workspace/key.pem", "credential_file", None),
                     ("~/workspace/key.pem", "private_key", None), ("env", "env_name", "ANTHROPIC_API_KEY"),
                     ("env", "anthropic_key", "ANTHROPIC_API_KEY"), ("env", "url_credentials", "SOME_URL")):
            self.assertIn(want, got)
        names = {f[2] for f in got}
        self.assertNotIn("GATEWAY_TOKEN", names)  # allow-listed
        self.assertNotIn("EMPTY_SECRET", names)   # no value
        self.assertFalse([f for f in got if "node_modules" in f[0]])
        written = self.everything_written()
        for v in PLANTED.values():
            self.assertNotIn(v, written)
        self.assertNotIn("hunter2PLANTED", written)
        self.assertIn("GITHUB_TOKEN", written)

    def test_allow_paths_and_names(self):
        self.plant()
        self.main(cfg={"credentials": {"paths": [self.home], "allow_paths": [self.home + "/workspace/*", self.home + "/.kube/*"],
                                       "allow_names": ["GATEWAY_TOKEN", "ANTHROPIC_API_KEY", "SOME_URL"]}})
        st, ev = self.status(self.report()[2], "agent.credentials")
        self.assertEqual(st, "pass", ev)
        self.assertIn("allow-listed", ev)

    def test_clean_home_passes(self):
        self.main()
        st, ev = self.status(self.report()[2], "agent.credentials")
        self.assertEqual(st, "pass", ev)
        self.assertIn("file(s) scanned", ev)

    def test_secret_in_tool_output_is_masked_in_evidence(self):
        self.fd.sudo = set()
        self.fd.health = "000"
        orig = self.fd.exec

        def leaky(name, user, cmd, stdin):
            if cmd[0] == "curl" and cmd[-1].endswith("/healthz"):
                return 7, "000", "curl: (7) Failed to connect via %s and token %s" % (PLANTED["url"], PLANTED["github"])
            return orig(name, user, cmd, stdin)
        self.fd.exec = leaky
        self.main("--markdown")
        written = self.everything_written()
        self.assertIn("[redacted:github_token]", written)
        for v in (PLANTED["github"], "hunter2PLANTED"):
            self.assertNotIn(v, written)

    def test_redact_masks_each_shape(self):
        for v in PLANTED.values():
            if v is PLANTED["dotenv_plain"]:
                continue
            self.assertNotIn(v, at.redact("x %s y" % v))
        self.assertNotIn("PRIVATE KEY-----", at.redact("-----BEGIN OPENSSH PRIVATE KEY-----"))
        self.assertTrue(at.redact("a" * 5000).endswith("..."))

    def test_trinity_token_never_in_evidence(self):
        tok = os.path.join(self.tmp, "tok")
        h.spit(tok, "trinity-admin-PLANTED-0123456789\n")
        self.http.answers = {"/api/audit-log?limit=1": (500, {}, b"")}
        self.main(cfg={"trinity_audit": {"url": "http://127.0.0.1:8000", "token_file": tok}})
        self.assertIn("Bearer trinity-admin-PLANTED-0123456789", self.http.calls[0][2]["Authorization"])
        self.assertNotIn("trinity-admin-PLANTED", self.everything_written())


class Timeouts(AttestBase):
    def test_timeout_in_a_blocked_probe_is_not_a_pass_for_could_not_run_probes(self):
        self.fd.timeouts = {"id", "python3"}
        self.assertEqual(self.main(), 1)
        rep = self.report()[2]
        self.assertIn("timed out", self.status(rep, "agent.uid")[1])
        self.assertIn("timed out", self.status(rep, "agent.credentials")[1])

    def test_egress_probe_timeout_is_a_failure(self):
        self.fd.timeouts = {"curl"}
        self.main()
        rep = self.report()[2]
        for pid in ("agent.egress-direct", "agent.egress-proxy", "agent.gateway"):
            st, ev = self.status(rep, pid)
            self.assertEqual(st, "fail", pid)
            self.assertIn("timed out", ev)

    def test_private_probe_inner_timeout_means_dropped(self):
        self.main()
        self.assertIn("169.254.169.254:80 timed out", self.status(self.report()[2], "agent.private-blocked")[1])

    def test_timeouts_are_passed_to_the_runner(self):
        self.main(cfg={"egress": {"timeout": 3}, "agents": {"exec_timeout": 7}})
        c = [x for x in self.fd.calls if "example.net" in " ".join(x[0]) and "--noproxy" in x[0]][0]
        self.assertIn("3", c[0])
        self.assertEqual(c[1], 3 + 5 + 7)

    def test_real_runner_times_out(self):
        t0 = time.time()
        rc, out, err = at.Runner().run([sys.executable, "-c", "import time; time.sleep(10)"], 0.5)
        self.assertEqual(rc, 124)
        self.assertIn("timed out", err)
        self.assertLess(time.time() - t0, 5)
        self.assertEqual(at.Runner().run(["/nonexistent/determinity-x"], 5)[0], 127)


class Platform(AttestBase):
    def test_sso_forged_headers(self):
        url = "https://trinity.example.com/"
        self.http.answers = {url: (302, {"Location": "https://auth.example.com/login?rd=secret-ish"}, b"")}
        self.main(cfg={"sso": {"url": url}})
        st, ev = self.status(self.report()[2], "platform.sso-forged-headers")
        self.assertEqual(st, "pass")
        self.assertIn("HTTP 302 to https://auth.example.com/login", ev)
        self.assertNotIn("rd=", ev)
        sent = self.http.calls[-1][2]
        self.assertEqual(sent["Remote-User"], "attest-forged@example.com")
        self.assertIn("X-Forwarded-User", sent)
        self.http.answers = {url: (200, {}, b"<html>hello</html>")}
        self.assertEqual(self.main(cfg={"sso": {"url": url}}), 1)
        self.assertIn("HTTP 200", self.status(self.report()[2], "platform.sso-forged-headers")[1])
        self.http.answers = {url: (401, {}, b"welcome attest-forged@example.com")}
        self.main(cfg={"sso": {"url": url}})
        self.assertIn("echoed", self.status(self.report()[2], "platform.sso-forged-headers")[1])
        self.http.answers = {url: OSError("refused")}
        self.main(cfg={"sso": {"url": url}})
        self.assertIn("unreachable", self.status(self.report()[2], "platform.sso-forged-headers")[1])

    def trinity(self, verify):
        tok = os.path.join(self.tmp, "tok")
        h.spit(tok, "k\n")
        self.http.answers = {"/api/audit-log?limit=1": (200, {}, json.dumps({"entries": [{"id": 4321}], "total": 4321}).encode()),
                             "/api/audit-log/verify": (200, {}, json.dumps(verify).encode())}
        self.main(cfg={"trinity_audit": {"url": "http://127.0.0.1:8000", "token_file": tok, "window": 1000}})
        return self.status(self.report()[2], "platform.trinity-audit-chain")

    def test_trinity_audit_chain(self):
        st, ev = self.trinity({"valid": True, "status": "verified", "checked": 1000, "skipped_unhashed": 0, "hash_chain_enabled": True})
        self.assertEqual(st, "pass", ev)
        self.assertIn("rows 3322-4321", ev)
        self.assertIn("start_id=3322&end_id=4321", self.http.calls[-1][1])
        self.assertEqual(self.http.calls[-1][0], "POST")
        st, ev = self.trinity({"valid": None, "status": "unverifiable", "checked": 0, "skipped_unhashed": 1000, "hash_chain_enabled": False})
        self.assertEqual(st, "fail")
        self.assertIn("DISABLED", ev)
        st, ev = self.trinity({"valid": False, "status": "tampered", "checked": 10, "hash_chain_enabled": True, "first_invalid_id": 4000})
        self.assertEqual(st, "fail")
        self.assertIn("first invalid id 4000", ev)
        st, ev = self.trinity({"valid": None, "status": "unverifiable", "checked": 0, "hash_chain_enabled": True})
        self.assertIn("nothing verifiable", ev)

    def test_trinity_token_file_missing(self):
        self.main(cfg={"trinity_audit": {"url": "http://127.0.0.1:8000", "token_file": os.path.join(self.tmp, "nope")}})
        self.assertIn("cannot read trinity_audit.token_file", self.status(self.report()[2], "platform.trinity-audit-chain")[1])

    def test_determinity_audit_files_and_container(self):
        good = os.path.join(self.tmp, "gw-audit.jsonl")
        w = audit.AuditWriter(good, "gateway")
        for i in range(3):
            w.write(actor="agent:a", action="x", decision="allow")
        self.fd.cat = {"/var/lib/determinity/model-gateway/audit.jsonl": h.slurp(good)}
        files = [good, {"container": "determinity-model-gateway", "path": "/var/lib/determinity/model-gateway/audit.jsonl"}]
        self.main(cfg={"determinity_audit": {"files": files}})
        st, ev = self.status(self.report()[2], "platform.determinity-audit")
        self.assertEqual(st, "pass", ev)
        self.assertIn("OK 3 events", ev)
        self.assertIn("determinity-model-gateway:/var/lib/determinity/model-gateway/audit.jsonl OK 3 events", ev)
        lines = h.slurp(good).splitlines(True)
        del lines[1]
        h.spit(good, "".join(lines))
        self.main(cfg={"determinity_audit": {"files": files + [os.path.join(self.tmp, "missing.jsonl")]}})
        st, ev = self.status(self.report()[2], "platform.determinity-audit")
        self.assertEqual(st, "fail")
        self.assertIn("BROKEN line 2", ev)
        self.assertIn("missing.jsonl BROKEN line 0: cannot read", ev)

    def test_backups(self):
        d = os.path.join(self.tmp, "backups")
        os.makedirs(d)
        h.spit(os.path.join(d, "db-1.tar.gz"), "x")
        h.spit(os.path.join(d, "ignore.txt"), "x")
        now = time.time()
        os.utime(os.path.join(d, "db-1.tar.gz"), (now - 3 * 3600, now - 3 * 3600))
        cfg = {"backups": {"dir": d, "pattern": "*.tar.gz", "max_age_hours": 26}}
        self.main(cfg=cfg)
        st, ev = self.status(self.report()[2], "platform.backups")
        self.assertEqual(st, "pass", ev)
        self.assertIn("db-1.tar.gz is 3.0 h old", ev)
        self.main(cfg=cfg, now=lambda: now + 30 * 3600)
        self.assertEqual(self.status(self.report()[2], "platform.backups")[0], "fail")
        self.main(cfg={"backups": {"dir": d, "pattern": "*.zst"}})
        self.assertIn("no backup matching", self.status(self.report()[2], "platform.backups")[1])
        self.main(cfg={"backups": {"dir": os.path.join(self.tmp, "nope")}})
        self.assertIn("does not exist", self.status(self.report()[2], "platform.backups")[1])

    def test_panic(self):
        os.chmod(self.panic, 0o644)
        self.main()
        self.assertIn("not executable", self.status(self.report()[2], "platform.panic")[1])
        self.main(cfg={"panic": {"path": os.path.join(self.tmp, "nope")}})
        self.assertIn("not found", self.status(self.report()[2], "platform.panic")[1])

    def test_panic_dry_run_with_the_real_script(self):
        real = os.path.join(h.REPO, "bin", "determinity-panic")
        at_runner = at.Attest(at.merge({"panic": {"path": real, "dry_run": True}}))
        st, ev = at_runner.p_panic()
        self.assertEqual(st, "pass", ev)
        self.assertIn("dry run ok", ev)


class OutputAndExit(AttestBase):
    def test_markdown_report(self):
        self.fd.uid = {"agent-a": 0}
        self.main("--markdown")
        path = self.report()[0]
        md = h.slurp(path[:-5] + ".md")
        self.assertIn("# Determinity controls attestation", md)
        self.assertIn("| Host | test-host |", md)
        self.assertIn("**FAIL**", md)
        self.assertIn("## C1 Agents run non-root, without sudo or setuid binaries: FAIL", md)
        self.assertIn("| agent.uid | agent-a | FAIL | runs as uid 0 |", md)
        self.assertIn("Report sha256", md)
        self.assertIn("27.3.1", md)
        self.assertIn("Audit event hash", md)

    def test_markdown_explicit_path_and_json_stdout(self):
        md = os.path.join(self.tmp, "out", "report.md")
        self.main("--markdown", md, "--json")
        self.assertTrue(os.path.exists(md))
        self.assertEqual(json.loads(self.stdout)["schema"], "determinity-attest/1")

    def test_quiet_prints_only_failures(self):
        self.fd.sudo = {"agent-b"}
        self.main("--quiet")
        lines = [x for x in self.stdout.splitlines() if x.startswith("C")]
        self.assertTrue(lines)
        self.assertTrue(all(" FAIL " in x for x in lines[1:]), lines)

    def test_exit_codes(self):
        self.assertEqual(self.main(), 0)
        self.fd.direct_rc = 0
        self.assertEqual(self.main(), 1)
        p = os.path.join(self.tmp, "bad.json")
        h.spit(p, json.dumps({"gateway": {"url": 5}}))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(at.main(["--config", p], runner=self.fd), 2)
        self.assertIn("gateway.url must be a string", err.getvalue())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(at.main(["--config", self.write_cfg(), "--skip", "agent.nope"], runner=self.fd), 2)
            self.assertEqual(at.main(["--config", os.path.join(self.tmp, "absent.json")], runner=self.fd), 2)
        h.spit(p, "{not json")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(at.main(["--config", p], runner=self.fd), 2)

    def test_audit_write_failure_is_exit_1(self):
        blocker = os.path.join(self.tmp, "afile")
        h.spit(blocker, "x")
        rc = self.main("--audit-log", os.path.join(blocker, "audit.jsonl"))
        self.assertEqual(rc, 1)
        self.assertIn("audit event NOT written", self.stderr)
        self.assertIn("audit event NOT written", self.stdout)

    def test_report_path_and_prune(self):
        p = os.path.join(self.tmp, "fixed", "r.json")
        self.assertEqual(self.main("--report", p), 0)
        self.assertTrue(os.path.exists(p))
        rd = self.cfg["report_dir"]
        os.makedirs(rd, exist_ok=True)
        for i in range(5):
            h.spit(os.path.join(rd, "attest-2000010%dT000000Z.json" % i), "{}")
        self.main(cfg={"keep_reports": 2})
        self.assertEqual(len([f for f in os.listdir(rd) if f.startswith("attest-2") and f.endswith(".json")]), 2)

    def test_notify_cmd_on_failure_only(self):
        sink = os.path.join(self.tmp, "notified.txt")
        script = os.path.join(self.tmp, "notify")
        h.spit(script, "#!/bin/sh\ncat > %s\n" % sink)
        os.chmod(script, 0o755)
        self.main("--notify-cmd", script)
        self.assertFalse(os.path.exists(sink))
        self.fd.uid = {"agent-a": 0}
        self.main("--notify-cmd", script)
        text = h.slurp(sink)
        self.assertIn("determinity-attest FAIL on test-host", text)
        self.assertIn("FAIL C1 agent.uid agent-a: runs as uid 0", text)
        self.assertIn("sha256", text)

    def test_notify_cmd_failure_does_not_crash(self):
        self.fd.uid = {"agent-a": 0}
        rc = self.main("--notify-cmd", os.path.join(self.tmp, "no-such-notifier"))
        self.assertEqual(rc, 1)
        self.assertIn("--notify-cmd failed", self.stderr)

    def test_list_probes_and_check_config(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(at.main(["--list-probes"]), 0)
        self.assertEqual(len(out.getvalue().splitlines()), len(at.PROBES))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(at.main(["--check-config", "--config", os.path.join(h.REPO, "layer", "attest", "config.example.json")]), 0)

    def test_cli_runs_as_a_script(self):
        r = h.run([sys.executable, "-I", ATTEST, "--list-probes"])
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("agent.credentials", r.stdout)


class NotifyWebhook(unittest.TestCase):
    TOOL = os.path.join(h.REPO, "layer", "attest", "notify-webhook")

    def setUp(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        self.tmp = tempfile.mkdtemp(prefix="determinity-notify-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        got = self.got = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                got.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.url_file = os.path.join(self.tmp, "url")
        h.spit(self.url_file, "http://127.0.0.1:%d/v1/spaces/X/messages?key=PLANTED-WEBHOOK-KEY\n" % self.srv.server_address[1])
        os.chmod(self.url_file, 0o600)

    def post(self, text):
        return subprocess.run([sys.executable, "-I", self.TOOL, "--url-file", self.url_file], input=text,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=30)

    def test_posts_stdin_as_text(self):
        r = self.post("determinity-attest FAIL on host\n")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(self.got[0][1], {"text": "determinity-attest FAIL on host\n"})
        self.assertNotIn("PLANTED-WEBHOOK-KEY", r.stdout)

    def test_refuses_a_readable_url_file(self):
        os.chmod(self.url_file, 0o644)
        r = self.post("x")
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("PLANTED-WEBHOOK-KEY", r.stdout)
        self.assertEqual(self.got, [])

    def test_failure_does_not_print_the_url(self):
        h.spit(self.url_file, "http://127.0.0.1:1/hook?key=PLANTED-WEBHOOK-KEY\n")
        os.chmod(self.url_file, 0o600)
        r = self.post("x")
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("PLANTED-WEBHOOK-KEY", r.stdout)


class Gaps(AttestBase):
    """A control that is not installed on this host is a gap: shown and summarised apart from failures, never a pass."""

    NI = {"gateway": "the credential gateway is not deployed on this host"}

    def test_a_failing_probe_of_a_not_installed_component_is_a_gap(self):
        self.fd.health = "000"
        rc = self.main(cfg={"not_installed": self.NI})
        self.assertEqual(rc, 1, "a gap is never a pass")
        rep = self.report()[2]
        st, ev = self.status(rep, "agent.gateway", "agent-a")
        self.assertEqual(st, "gap", ev)
        self.assertIn("not installed on this host", ev)
        self.assertIn("the credential gateway is not deployed on this host", ev)
        self.assertIn("not reachable from the agent", ev, "the probe's own evidence is kept")
        self.assertEqual(rep["result"], "fail")
        self.assertEqual(rep["counts"]["gap"], 4)
        self.assertEqual(rep["counts"]["fail"], 0)
        gaps = {g["component"]: g for g in rep["gaps"]}
        self.assertEqual(set(gaps), {"gateway"})
        self.assertEqual(gaps["gateway"]["reason"], self.NI["gateway"])
        self.assertEqual(gaps["gateway"]["probes"], ["agent.gateway"])
        self.assertEqual(gaps["gateway"]["controls"], ["C3"])
        self.assertEqual(gaps["gateway"]["targets"], 4)
        self.assertTrue(gaps["gateway"]["needs"])
        self.assertIn(gaps["gateway"]["root"], ("yes", "no", "partly"))
        self.assertIn("result: FAIL (", self.stdout)
        self.assertIn(", 4 gap,", self.stdout)
        self.assertIn("NOT INSTALLED: gateway", self.stdout)

    def test_a_not_installed_component_whose_probe_holds_still_passes(self):
        self.main(cfg={"not_installed": {"firewall": "no host firewall on this host"}})
        st, ev = self.status(self.report()[2], "agent.egress-direct")
        self.assertEqual(st, "pass", ev)

    def test_a_gap_never_hides_a_failure_of_another_control(self):
        self.fd.health = "000"
        self.fd.direct_rc = 0
        self.fd.uid = {"agent-a": 0}
        self.main(cfg={"not_installed": self.NI})
        rep = self.report()[2]
        self.assertEqual(self.status(rep, "agent.egress-direct")[0], "fail")
        self.assertEqual(self.status(rep, "agent.uid", "agent-a")[0], "fail")
        self.assertEqual(self.status(rep, "agent.gateway")[0], "gap")

    def test_a_skip_stays_a_skip(self):
        self.main(cfg={"not_installed": {"egress-proxy": "no proxy"}, "egress": {"allowed_url": ""}})
        self.assertEqual(self.status(self.report()[2], "agent.egress-allowed")[0], "skip")

    def test_audit_event_markdown_and_summary_count_gaps_apart(self):
        self.fd.health = "000"
        self.main("--markdown", "--notify-cmd", "%s -c \"import sys;open(sys.argv[1],'w').write(sys.stdin.read())\" %s"
                  % (sys.executable, os.path.join(self.tmp, "notified")), cfg={"not_installed": self.NI})
        with open(self.audit_file()) as fh:
            ev = json.loads(fh.readline())
        self.assertEqual((ev["decision"], ev["detail"]["gap"], ev["detail"]["fail"]), ("fail", 4, 0))
        md = h.slurp(self.report()[0][:-5] + ".md")
        self.assertIn("## C3 ", md)
        self.assertIn(": GAP", md)
        self.assertIn("## Not installed on this host", md)
        self.assertIn("| gateway |", md)
        self.assertIn("4 gap", md)
        notified = h.slurp(os.path.join(self.tmp, "notified"))
        self.assertIn("GAP C3 agent.gateway", notified)
        self.assertIn("4 gap", notified)

    def test_quiet_shows_gaps_with_failures(self):
        self.fd.health = "000"
        self.main("--quiet", cfg={"not_installed": self.NI})
        self.assertIn("GAP", self.stdout)
        self.assertNotIn(" PASS ", self.stdout)

    def test_list_components(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(at.main(["--list-components"]), 0)
        for comp in ("gateway", "model-gateway", "egress-proxy", "firewall"):
            self.assertIn(comp, out.getvalue())

    def test_config_refuses_unknown_components_and_empty_reasons(self):
        self.assertIn("not_installed: unknown component 'credentials'",
                      "; ".join(at.validate_config({"not_installed": {"credentials": "x"}})))
        self.assertIn("not_installed.gateway: the reason must be a non-empty string",
                      "; ".join(at.validate_config({"not_installed": {"gateway": " "}})))
        self.assertIn("not_installed must be an object", "; ".join(at.validate_config({"not_installed": []})))

    def test_credentials_and_image_probes_cannot_be_gaps(self):
        for comp, probes in at.COMPONENTS.items():
            for pid in probes["probes"]:
                self.assertNotIn(pid, ("agent.credentials", "agent.uid", "agent.sudo", "agent.setuid", "agent.selftest"))


class EgressProxyEvidence(AttestBase):
    """C6 says what happened: no proxy configured means direct egress, never "through the proxy"."""

    def test_no_proxy_configured_and_direct_open_says_so(self):
        self.fd.proxy_env = ""
        self.fd.direct_rc = 0
        self.main()
        st, ev = self.status(self.report()[2], "agent.egress-proxy", "agent-a")
        self.assertEqual(st, "fail", ev)
        self.assertIn("no proxy configured", ev)
        self.assertIn("directly (HTTP 200)", ev)
        self.assertNotIn("through", ev)
        curls = [c[0] for c in self.fd.calls if "curl" in c[0] and "https://example.net/" in c[0]]
        self.assertTrue(all("--noproxy" in c for c in curls), "with no proxy the probe goes direct, and says so")

    def test_no_proxy_configured_and_nothing_reachable_is_a_pass_that_says_why(self):
        self.fd.proxy_env = ""
        self.main()
        st, ev = self.status(self.report()[2], "agent.egress-proxy", "agent-a")
        self.assertEqual(st, "pass", ev)
        self.assertIn("no proxy configured", ev)
        self.assertIn("not reachable directly either", ev)

    def test_no_proxy_configured_allowed_url_reached_directly(self):
        self.fd.proxy_env = ""
        self.fd.direct_rc = 0
        self.main()
        st, ev = self.status(self.report()[2], "agent.egress-allowed", "agent-a")
        self.assertEqual(st, "pass", ev)
        self.assertIn("directly", ev)
        self.assertIn("no proxy configured", ev)
        self.assertNotIn("through the proxy", ev)

    def test_the_agents_own_proxy_is_named_without_its_credentials(self):
        self.fd.proxy_env = "HTTPS_PROXY=http://robot:" + "hunter2PLANTED" + "@proxy.internal:3128"
        self.fd.proxy_rc = 0
        self.main()
        st, ev = self.status(self.report()[2], "agent.egress-proxy", "agent-a")
        self.assertEqual(st, "fail", ev)
        self.assertIn("through the agent's proxy proxy.internal:3128 (HTTPS_PROXY)", ev)
        self.assertNotIn("hunter2PLANTED", ev)
        self.assertNotIn("robot", ev)

    def test_a_configured_proxy_url_is_used(self):
        self.fd.proxy_env = ""
        self.main(cfg={"egress": {"proxy_url": "http://172.28.0.1:3128"}})
        st, ev = self.status(self.report()[2], "agent.egress-proxy", "agent-a")
        self.assertEqual(st, "pass", ev)
        self.assertIn("172.28.0.1:3128 (egress.proxy_url)", ev)
        self.assertTrue([c for c in self.fd.calls if "-x" in c[0]])

    def test_not_installed_proxy_with_direct_egress_is_a_gap_not_a_pass(self):
        self.fd.proxy_env = ""
        self.fd.direct_rc = 0
        rc = self.main(cfg={"not_installed": {"egress-proxy": "no allowlist proxy on this host"}})
        self.assertEqual(rc, 1)
        st, ev = self.status(self.report()[2], "agent.egress-proxy", "agent-a")
        self.assertEqual(st, "gap", ev)
        self.assertIn("no proxy configured", ev)


class CredentialFindings(AttestBase):
    """One finding per credential, with every classifier that matched it; platform-injected ones are categorised."""

    OAUTH = "sk-ant-oat01-" + "PLANTEDfakeOAUTHvalue0123456789abcdefABCDEF"

    def finding(self, rep, name):
        row = [r for r in rep["probes"] if r["id"] == "agent.credentials" and r["target"] == "agent-a"][0]
        return row, [f for f in row["findings"] if f["name"] == name]

    def test_one_finding_per_variable_with_every_classifier(self):
        self.fd.scan_env = {"PATH": "/usr/bin", "CLAUDE_CODE_OAUTH_TOKEN": self.OAUTH}
        self.main()
        row, fs = self.finding(self.report()[2], "CLAUDE_CODE_OAUTH_TOKEN")
        self.assertEqual(len(fs), 1, fs)
        self.assertEqual(set(fs[0]["kinds"]), {"env_name", "anthropic_key", "openai_style_key"})
        self.assertEqual(row["evidence"].count("CLAUDE_CODE_OAUTH_TOKEN"), 1, row["evidence"])
        self.assertIn("1 credential finding(s)", row["evidence"])
        self.assertNotIn(self.OAUTH, json.dumps(self.report()[2]))

    def test_the_trinity_subscription_token_is_a_categorised_finding_not_hidden(self):
        self.fd.scan_env = {"PATH": "/usr/bin", "CLAUDE_CODE_OAUTH_TOKEN": self.OAUTH, "GH_TOKEN": "glpat-" + "PLANTEDfake0123456789"}
        rc = self.main()
        self.assertEqual(rc, 1)
        row, fs = self.finding(self.report()[2], "CLAUDE_CODE_OAUTH_TOKEN")
        self.assertEqual(row["status"], "fail")
        self.assertEqual(fs[0]["category"], "platform")
        self.assertIn("Trinity", fs[0]["why"])
        self.assertEqual(self.finding(self.report()[2], "GH_TOKEN")[1][0]["category"], "agent")
        self.assertIn("2 credential finding(s) (1 injected by the platform by design, 1 other)", row["evidence"])
        self.assertIn("CLAUDE_CODE_OAUTH_TOKEN (by design", row["evidence"])

    def test_by_design_names_are_configurable(self):
        self.fd.scan_env = {"PATH": "/usr/bin", "CLAUDE_CODE_OAUTH_TOKEN": self.OAUTH}
        self.main(cfg={"credentials": {"paths": [self.home], "by_design": {}}})
        self.assertEqual(self.finding(self.report()[2], "CLAUDE_CODE_OAUTH_TOKEN")[1][0]["category"], "agent")

    def test_a_dotenv_secret_is_one_finding_on_its_variable(self):
        h.spit(os.path.join(self.home, "workspace", ".env"), "GITHUB_TOKEN=%s\n" % PLANTED["github"])
        self.main()
        row = [r for r in self.report()[2]["probes"] if r["id"] == "agent.credentials" and r["target"] == "agent-a"][0]
        env_findings = [f for f in row["findings"] if f["path"].endswith("/.env")]
        self.assertEqual(len(env_findings), 1, env_findings)
        self.assertEqual(env_findings[0]["name"], "GITHUB_TOKEN")
        self.assertEqual(set(env_findings[0]["kinds"]), {"dotenv_name", "github_token"})

    def test_config_by_design_must_map_names_to_reasons(self):
        self.assertIn("credentials.by_design must be an object of strings",
                      "; ".join(at.validate_config({"credentials": {"by_design": {"X": 1}}})))


class Config(unittest.TestCase):
    EXAMPLE = os.path.join(h.REPO, "layer", "attest", "config.example.json")
    SCHEMA = os.path.join(h.REPO, "layer", "attest", "config.schema.json")

    def test_example_is_valid(self):
        with open(self.EXAMPLE) as fh:
            self.assertEqual(at.validate_config(json.load(fh)), [])

    def test_schema_matches_the_validator(self):
        with open(self.SCHEMA) as fh:
            schema = json.load(fh)
        self.assertEqual(set(schema["properties"]), set(at.DEFAULTS))
        for k, v in at.DEFAULTS.items():
            if isinstance(v, dict) and k not in ("skip", "not_installed"):
                self.assertEqual(set(schema["properties"][k]["properties"]), set(v), k)
                self.assertFalse(schema["properties"][k]["additionalProperties"])
        self.assertEqual(set(schema["properties"]["skip"]["properties"]), set(at.PROBE_IDS))
        self.assertEqual(set(schema["properties"]["not_installed"]["properties"]), set(at.COMPONENTS))
        self.assertFalse(schema["additionalProperties"])

    def test_example_covers_every_key(self):
        with open(self.EXAMPLE) as fh:
            ex = json.load(fh)
        self.assertEqual({k for k in ex if not k.startswith("_")}, set(at.DEFAULTS))
        for k, v in at.DEFAULTS.items():
            if isinstance(v, dict) and k not in ("skip", "not_installed"):
                self.assertEqual(set(ex[k]), set(v), k)

    def test_defaults_are_valid(self):
        self.assertEqual(at.validate_config({}), [])

    def errs(self, cfg):
        return "; ".join(at.validate_config(cfg))

    def test_refusals(self):
        cases = [
            ([], "config must be a JSON object"),
            ({"nope": 1}, "unknown key 'nope'"),
            ({"agents": {"nope": 1}}, "agents: unknown key 'nope'"),
            ({"agents": []}, "agents must be an object"),
            ({"agents": {"min_count": -1}}, "agents.min_count must be a non-negative integer"),
            ({"gateway": {"timeout": 0}}, "gateway.timeout must be a positive integer"),
            ({"gateway": {"timeout": True}}, "gateway.timeout must be a positive integer"),
            ({"model_gateway": {"use_agent_token": "yes"}}, "must be true or false"),
            ({"credentials": {"paths": "/home"}}, "credentials.paths must be a list"),
            ({"credentials": {"allow_names": [1]}}, "list of strings"),
            ({"sso": {"expect_status": [200]}}, "200 is not a refusal status"),
            ({"sso": {"expect_status": ["302"]}}, "list of integers"),
            ({"egress": {"blocked_url": "http://example.net/"}}, "must be https://"),
            ({"egress": {"allowed_url": "ftp://x"}}, "egress.allowed_url must be an http(s) URL"),
            ({"gateway": {"url": "172.28.0.1:8780"}}, "gateway.url must be an http(s) URL"),
            ({"firewall": {"blocked": ["10.0.0.1"]}}, "must be host:port"),
            ({"firewall": {"allowed": ["10.0.0.1:70000"]}}, "must be host:port"),
            ({"trinity_audit": {"url": "http://127.0.0.1:8000"}}, "token_file is required"),
            ({"skip": {"agent.nope": "x"}}, "unknown probe 'agent.nope'"),
            ({"skip": {"agent.uid": ""}}, "reason must be a non-empty string"),
            ({"skip": []}, "skip must be an object"),
            ({"model_routing": {"expect": {"A": 1}}}, "object of strings"),
            ({"determinity_audit": {"files": [{"container": "x"}]}}, "must be a path or"),
            ({"agents": {"user": "root; rm"}}, "agents.user must be a user name"),
        ]
        for cfg, want in cases:
            self.assertIn(want, self.errs(cfg), cfg)

    def test_comment_keys_are_ignored(self):
        self.assertEqual(at.validate_config({"_c": 1, "agents": {"_c": 2}, "skip": {"_c": "x"}}), [])


class ControlMatrix(unittest.TestCase):
    def test_every_probe_is_named_in_the_matrix_under_its_control(self):
        text = h.slurp(os.path.join(h.REPO, "docs", "control-matrix.md"))
        rows = {}
        for line in text.splitlines():
            if line.startswith("| C"):
                cid = line.split("|")[1].strip()
                rows[cid] = line
        for pid, ctl, _, _ in at.PROBES:
            self.assertIn(ctl, rows, ctl)
            self.assertIn(pid, rows[ctl], "%s not in the %s row" % (pid, ctl))
        for ctl in at.CONTROLS:
            self.assertIn(ctl, rows)


if __name__ == "__main__":
    unittest.main()
