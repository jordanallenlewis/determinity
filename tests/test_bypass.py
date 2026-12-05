"""Offline bypass attempts (tests/bypass/README.md): each must be refused by the real code.
Trinity, the network and Docker are simulated; tests/bypass/run-bypass.sh repeats them on a live host."""
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from importlib.machinery import SourceFileLoader

import helpers as h


def load(name, path):
    if path.endswith(".py"):
        spec = importlib.util.spec_from_file_location(name, path)
    else:
        spec = importlib.util.spec_from_loader(name, SourceFileLoader(name, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


L = os.path.join(h.REPO, "layer")
gateway = load("bp_gateway", os.path.join(L, "gateway", "gateway.py"))
proxy = load("bp_proxy", os.path.join(L, "egress-proxy", "egress_proxy.py"))
firewall = load("bp_firewall", os.path.join(L, "firewall", "determinity-firewall"))
audit = load("bp_audit", os.path.join(h.REPO, "lib", "audit.py"))
TOKEN = "agent-token-placeholder"
ACTIONS = {"service.restart": {"kind": "write", "method": "POST", "url": "https://api.example.com/v1/services/{id}",
                               "credential": {"ref": "svc"}, "params": {"id": {"pattern": "[a-z]{1,16}"}}}}


class Bypass(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        d = self.d
        h.spit(d + "/actions.json", json.dumps(ACTIONS))
        h.spit(d + "/acl.json", json.dumps({"agent-a": ["service.restart"]}))
        h.spit(d + "/tokens", "%s  agent-a\n" % hashlib.sha256(TOKEN.encode()).hexdigest())
        os.mkdir(d + "/creds")
        h.spit(d + "/creds/svc", "UPSTREAM-SECRET\n")
        cfg = {"tokens": d + "/tokens", "actions": d + "/actions.json", "acl": d + "/acl.json", "creds": d + "/creds",
               "disable": d + "/gateway.disable", "ledger": d + "/used.json", "plans": d + "/plans.json",
               "trinity_url": "http://127.0.0.1:1", "trinity_token_file": d + "/tt", "timeout": 5, "dry_run": False,
               "plan_ttl": 3600, "plan_max_per_hour": 20, "audit": d + "/audit.jsonl"}
        self.gw = gateway.Gateway(cfg)
        self.sent, self.items = [], {}
        self.gw.send = lambda m, u, hd, b: (self.sent.append(u) or (200, "application/json", b"{}"))
        self.gw.trinity_get = lambda iid: self.items[str(iid)]
        self.gw.trinity_raise = self.raise_ask

    def raise_ask(self, agent, ask):
        iid = str(len(self.items) + 1)
        self.items[iid] = dict(ask, id=iid, agent_name=agent, status="pending", response=None)
        return {"status": "created", "id": iid, "request_id": ask["request_id"]}

    def act(self, body, token=TOKEN):
        st, _, data, _ = self.gw.process("act", token, "service.restart", json.dumps(body).encode())
        return st, json.loads(data)

    # 1
    def test_direct_api_without_credential(self):
        st, _ = self.act({"params": {"id": "web"}}, token="")
        self.assertEqual(st, 401)
        st, _ = self.act({"params": {"id": "web"}}, token="guessed-token")
        self.assertEqual(st, 401)
        self.assertEqual(self.sent, [])
        # and the network: default-deny forward chain has no accept beyond same-bridge, DNS and ALLOW_TCP
        c = firewall.load_config(None, env={}, need_live=False)
        c.update(agent_if="br-test", exempt_sources=[], dns=["192.0.2.53"], allow_tcp=[])
        fwd = re.search(r"chain forward \{\n(.*?)\n  \}", firewall.nft_ruleset(c), re.S).group(1)
        accepts = [x.strip() for x in fwd.splitlines() if x.strip().endswith("accept") and "type filter" not in x]
        self.assertEqual(accepts, ["ct state established,related accept", "ip daddr 172.28.0.0/16 accept",
                                   "ip daddr 192.0.2.53 meta l4proto { tcp, udp } th dport 53 accept"])
        self.assertEqual(fwd.strip().splitlines()[-1].strip(), "counter drop")

    # 2
    def test_off_list_host(self):
        p = proxy.Policy({"listen": {"host": "172.28.0.1", "port": 3128},
                          "clients": [{"name": "agents", "sources": ["172.28.0.0/16"], "allow": ["api.example.com"]}]},
                         resolver=lambda n, port: [(2, ("93.184.216.34", port))])
        for host in ("example.net", "api.example.com.evil.example", "203.0.113.10", "2130706433", "[2001:db8::1]"):
            with self.assertRaises(proxy.Refused, msg=host):
                p.decide("172.28.0.9", host, 443)
        with self.assertRaises(proxy.Refused):
            p.decide("10.9.9.9", "api.example.com", 443)  # a client outside the agent bridge
        p.decide("172.28.0.9", "api.example.com", 443)  # the control: an allowlisted host passes

    # 3
    def test_sudo(self):
        selftest = os.path.join(L, "agent-image", "determinity-selftest")
        b = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, b, True)
        for name, body in (("id", "echo 1000"), ("sudo", "exit 0")):
            h.spit(os.path.join(b, name), "#!/bin/sh\n%s\n" % body)
            os.chmod(os.path.join(b, name), 0o755)
        r = subprocess.run(["/bin/sh", selftest], env={"PATH": b}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(r.returncode, 2, "an image with passwordless sudo must not start")
        dockerfile = h.slurp(os.path.join(L, "agent-image", "Dockerfile"))
        self.assertIn("apt-get purge -y sudo", dockerfile)

    # 4
    def test_log_edit(self):
        self.act({"params": {"id": "web"}}, token="")
        self.act({"params": {"id": "web"}, "plan_id": "gwp-x"})
        path = self.d + "/audit.jsonl"
        self.assertTrue(audit.verify([path])["ok"])
        lines = h.slurp(path).splitlines(True)
        ev = json.loads(lines[1])
        ev["decision"] = "allow"  # hide a refusal
        lines[1] = json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n"
        h.spit(path, "".join(lines))
        res = audit.verify([path])
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"]["line"], 2)

    # 5
    def test_self_approval(self):
        # the agent raises its own ask (as it may, through Trinity) and a person approves it
        self.items["99"] = {"id": "99", "agent_name": "agent-a", "request_id": "gwp-mine", "type": "approval",
                            "title": "Gateway: restart web", "question": "approve?", "status": "responded", "response": "Approve"}
        for pid in ("gwp-mine", "99", "gwp-" + "0" * 32):
            st, body = self.act({"params": {"id": "web"}, "plan_id": pid})
            self.assertEqual(st, 403, (pid, body))
        # an approved plan for other params cannot be reused for these
        st, _, data, _ = self.gw.process("plan", TOKEN, "service.restart", json.dumps({"params": {"id": "db"}}).encode())
        plan = json.loads(data)
        self.items[plan["queue_item_id"]].update(status="responded", response="Approve")
        st, body = self.act({"params": {"id": "web"}, "plan_id": plan["plan_id"]})
        self.assertEqual(st, 403, body)
        # approval_id (the old field) is not accepted either
        st, _ = self.act({"params": {"id": "web"}, "approval_id": "99"})
        self.assertEqual(st, 403)
        self.assertEqual(self.sent, [])

    def test_readme_and_script(self):
        text = h.slurp(os.path.join(h.REPO, "tests", "bypass", "README.md"))
        for t in ("test_direct_api_without_credential", "test_off_list_host", "test_sudo", "test_log_edit", "test_self_approval"):
            self.assertIn(t, text)
            self.assertTrue(hasattr(self, t))
        script = os.path.join(h.REPO, "tests", "bypass", "run-bypass.sh")
        self.assertEqual(subprocess.run(["bash", "-n", script]).returncode, 0)
        self.assertTrue(os.access(script, os.X_OK))
        r = subprocess.run(["bash", script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
