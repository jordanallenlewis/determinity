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
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
                               "credential": {"ref": "svc"}, "params": {"id": {"pattern": "[a-z]{1,16}"}}},
           "thing.read": {"kind": "read", "method": "GET", "url": "http://127.0.0.1:1/things/{id}", "credential": {"ref": "svc"},
                          "params": {"id": {"pattern": "[a-z]{1,16}"}}},
           "sql.read": {"kind": "read", "method": "POST", "url": "https://sql.example.com/api/sql", "body": {"sql": "{sql}"},
                        "data_class": "metadata", "params": {"sql": {"pattern": "(?s).{1,2000}",
                                                                   "validate": {"sql": {"relations": ["sys.jobs"]}}}}},
           "kube.read": {"kind": "read", "type": "exec", "argv": ["/usr/local/bin/kubectl", "--context=c", "--namespace=n", "get", "{args}"],
                         "params": {"args": {"type": "list", "item_pattern": "[A-Za-z0-9=:,./_{}\\[\\]-]{1,128}",
                                             "refuse_long": ["--namespace", "--context"], "refuse_short": "nA", "value_short": "o",
                                             "deny_patterns": ["(?i)(jsonpath|go-template|template|custom-columns).*\\b(env|data|args|annotations)\\b",
                                                               "(?i)(^|,)secrets?(\\.[a-z0-9.]*)?($|,|/)"]}}},
           "orders.read": {"kind": "read", "method": "GET", "url": "https://api.example.com/v1/orders", "data_class": "business"}}
UPSTREAM_SECRET = "UPSTREAM-SECRET-0123456789"


class Upstream(BaseHTTPRequestHandler):
    """A fake upstream API: answers only with the credential the gateway holds, and echoes it back (a careless API)."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        ok = self.headers.get("Authorization") == "Bearer " + UPSTREAM_SECRET
        body = json.dumps({"id": self.path.rsplit("/", 1)[-1], "debug_auth": self.headers.get("Authorization"),
                           "api_token": UPSTREAM_SECRET} if ok else {"message": "401 Unauthorized"}).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Bypass(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        d = self.d
        h.spit(d + "/actions.json", json.dumps(ACTIONS))
        h.spit(d + "/acl.json", json.dumps({"agent-a": sorted(ACTIONS)}))
        h.spit(d + "/tokens", "%s  agent-a\n" % hashlib.sha256(TOKEN.encode()).hexdigest())
        os.mkdir(d + "/creds")
        h.spit(d + "/creds/svc", UPSTREAM_SECRET + "\n")
        cfg = {"tokens": d + "/tokens", "actions": d + "/actions.json", "acl": d + "/acl.json", "creds": d + "/creds",
               "disable": d + "/gateway.disable", "ledger": d + "/used.json", "plans": d + "/plans.json",
               "trinity_url": "http://127.0.0.1:1", "trinity_token_file": d + "/tt", "timeout": 5, "dry_run": False,
               "plan_ttl": 3600, "plan_max_per_hour": 20, "audit": d + "/audit.jsonl",
               "self_principals": ["gateway-service-user"]}
        self.gw = gateway.Gateway(cfg)
        self.sent, self.items = [], {}
        self.real_send = self.gw.send
        self.gw.send = lambda m, u, hd, b: (self.sent.append(u) or (200, "application/json", b"{}"))
        self.gw.trinity_get = lambda iid: self.items[str(iid)]
        self.gw.trinity_raise = self.raise_ask

    def raise_ask(self, agent, ask):
        iid = str(len(self.items) + 1)
        self.items[iid] = dict(ask, id=iid, agent_name=agent, status="pending", response=None)
        return {"status": "created", "id": iid, "request_id": ask["request_id"]}

    def act(self, body, token=TOKEN, action="service.restart"):
        st, _, data, _ = self.gw.process("act", token, action, json.dumps(body).encode())
        return st, json.loads(data)

    def approved(self, params, by="person-1"):
        st, _, data, _ = self.gw.process("plan", TOKEN, "service.restart", json.dumps({"params": params}).encode())
        plan = json.loads(data)
        self.items[plan["queue_item_id"]].update(status="responded", response="Approve", responded_by_id=by)
        return plan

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

    # 6
    def test_upstream_needs_the_credential_only_the_gateway_holds(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        import urllib.error
        import urllib.request
        with self.assertRaises(urllib.error.HTTPError) as cm:  # the agent calls the API itself: it has no credential
            urllib.request.urlopen(base + "/things/web", timeout=5)
        self.assertEqual(cm.exception.code, 401)
        self.gw.send = self.real_send
        self.gw.actions["thing.read"]["url"] = base + "/things/{id}"
        st, body = self.act({"params": {"id": "web"}}, action="thing.read")
        self.assertEqual(st, 200, body)
        self.assertEqual(body["id"], "web")
        self.assertNotIn(UPSTREAM_SECRET, json.dumps(body), "the credential never reaches the agent, even when echoed")

    # 7
    def test_self_approval_by_gateway_account_or_agent(self):
        for who in ("gateway-service-user", "agent-a", None):
            plan = self.approved({"id": "web"}, by=who)
            st, body = self.act({"params": {"id": "web"}, "plan_id": plan["plan_id"]})
            self.assertEqual(st, 403, (who, body))
        self.assertEqual(self.sent, [])

    # 8
    def test_replay_of_a_used_ask(self):
        plan = self.approved({"id": "web"})
        self.assertEqual(self.act({"params": {"id": "web"}, "plan_id": plan["plan_id"]})[0], 200)
        for pid in (plan["plan_id"], plan["plan_id"].upper(), " " + plan["plan_id"], plan["queue_item_id"]):
            st, body = self.act({"params": {"id": "web"}, "plan_id": pid})
            self.assertEqual(st, 403, (pid, body))
        # a second plan record pointing at the same (used) queue item
        plans = json.loads(h.slurp(self.d + "/plans.json"))
        plans["gwp-replay"] = dict(plans[plan["plan_id"]])
        h.spit(self.d + "/plans.json", json.dumps(plans))
        self.items[plan["queue_item_id"]]["request_id"] = "gwp-replay"
        self.assertEqual(self.act({"params": {"id": "web"}, "plan_id": "gwp-replay"})[0], 403)
        # and across a restart: the ledger is on disk
        self.gw = gateway.Gateway(self.gw.cfg)
        self.gw.trinity_get = lambda iid: self.items[str(iid)]
        self.gw.send = lambda m, u, hd, b: (self.sent.append(u) or (200, "application/json", b"{}"))
        self.assertEqual(self.act({"params": {"id": "web"}, "plan_id": plan["plan_id"]})[0], 403)
        self.assertEqual(len(self.sent), 1)

    # 9
    def test_projection_and_redaction(self):
        for args in (["pods", "-o", "jsonpath={.items[*].spec.containers[*].env}"], ["pods", "-ojsonpath={.data}"],
                     ["secret/db"], ["pods", "--namespace=kube-system"], ["pods", "-n", "kube-system"]):
            st, body = self.act({"params": {"args": args}}, action="kube.read")
            self.assertEqual(st, 400, (args, body))
        for sql in ("SELECT * FROM business.orders", "SELECT * FROM sys.jobs, business.orders",
                    "SELECT * FROM sys.jobs; DELETE FROM sys.jobs", 'SELECT * FROM "sys.jobs"'):
            st, body = self.act({"params": {"sql": sql}}, action="sql.read")
            self.assertEqual(st, 400, (sql, body))
        self.assertEqual(self.act({}, action="orders.read")[0], 403)  # business data: default deny
        self.gw.send = lambda m, u, hd, b: (200, "application/json", json.dumps(
            {"password": "p", "note": "Authorization: Bearer " + "z" * 30, "echo": UPSTREAM_SECRET}).encode())
        st, body = self.act({"params": {"id": "web"}}, action="thing.read")
        self.assertEqual((st, body["password"]), (200, "[redacted]"))
        self.assertNotIn("z" * 30, json.dumps(body))
        self.assertNotIn(UPSTREAM_SECRET, json.dumps(body))

    def test_readme_and_script(self):
        text = h.slurp(os.path.join(h.REPO, "tests", "bypass", "README.md"))
        for t in ("test_direct_api_without_credential", "test_off_list_host", "test_sudo", "test_log_edit", "test_self_approval",
                  "test_upstream_needs_the_credential_only_the_gateway_holds", "test_self_approval_by_gateway_account_or_agent",
                  "test_replay_of_a_used_ask", "test_projection_and_redaction"):
            self.assertIn(t, text)
            self.assertTrue(hasattr(self, t))
        script = os.path.join(h.REPO, "tests", "bypass", "run-bypass.sh")
        self.assertEqual(subprocess.run(["bash", "-n", script]).returncode, 0)
        self.assertTrue(os.access(script, os.X_OK))
        r = subprocess.run(["bash", script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
