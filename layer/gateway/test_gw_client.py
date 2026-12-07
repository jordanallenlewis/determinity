#!/usr/bin/env python3
"""bin/gw against a real gateway HTTP server (upstream faked): JSON output and the exit-code contract
0 ok / 1 upstream error / 2 refused / 3 unreachable. Run: python3 test_gw_client.py"""
import json
import os
import subprocess
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer

import gateway
import test_gateway_v2 as v2

GW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", "gw")


class Client(unittest.TestCase):
    def setUp(self):
        v2.Base.setUp(self)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), gateway.Handler)
        srv.gw = self.gw
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.url = "http://127.0.0.1:%d" % srv.server_address[1]

    # borrow the fixtures
    actions, acl, make, fake_send, fake_raise, approve = (v2.Base.actions, v2.Base.acl, v2.Base.make, v2.Base.fake_send,
                                                          v2.Base.fake_raise, v2.Base.approve)

    def run_gw(self, *args, token=v2.TOKEN_A, url=None):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GATEWAY_URL": url or self.url, "GATEWAY_TOKEN": token}
        r = subprocess.run([sys.executable, GW] + list(args), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=30)
        return r.returncode, json.loads(r.stdout) if r.stdout.strip() else None

    def test_ok(self):
        code, out = self.run_gw("api.read", "--param", "id=x")
        self.assertEqual((code, out), (0, {"ok": 1}))

    def test_list_param_as_json(self):
        code, out = self.run_gw("k8s.read", "--param", "verb=get", "--json-param", 'args=["pods","-o","wide"]')
        self.assertEqual(code, 0, out)
        self.assertEqual(out["json"]["argv"][-3:], ["pods", "-o", "wide"])

    def test_refused(self):
        self.assertEqual(self.run_gw("api.read", "--param", "id=x", token="wrong")[0], 2)
        code, out = self.run_gw("api.read", "--param", "id=NOT VALID")
        self.assertEqual((code, out["error"]), (2, "refused"))
        self.assertEqual(self.run_gw("orders.read")[0], 2)  # data class

    def test_upstream_error(self):
        self.reply = (500, "application/json", b'{"message": "boom"}')
        code, out = self.run_gw("api.read", "--param", "id=x")
        self.assertEqual((code, out), (1, {"message": "boom"}))
        self.assertEqual(self.run_gw("k8s.read", "--param", "verb=get", "--json-param", 'args=["--fail"]')[0], 1)

    def test_unavailable_dependency(self):
        def down(*a):
            raise gateway.Unavailable(504, "upstream unreachable")
        self.gw.send = down
        code, out = self.run_gw("api.read", "--param", "id=x")
        self.assertEqual((code, out["error"]), (3, "unavailable"))

    def test_gateway_unreachable(self):
        code, out = self.run_gw("api.read", "--param", "id=x", url="http://127.0.0.1:9")
        self.assertEqual((code, out["error"]), (3, "unreachable"))

    def test_plan_then_act(self):
        code, plan = self.run_gw("note.post", "--plan", "--param", "mr=1", "--param", "sha=abc1234", "--param", "note=hi")
        self.assertEqual(code, 0, plan)
        self.approve(plan["queue_item_id"])
        code, out = self.run_gw("note.post", "--plan-id", plan["plan_id"], "--param", "mr=1", "--param", "sha=abc1234", "--param", "note=hi")
        self.assertEqual(code, 0, out)
        code, out = self.run_gw("note.post", "--plan-id", plan["plan_id"], "--param", "mr=1", "--param", "sha=abc1234", "--param", "note=hi")
        self.assertEqual(code, 2)

    def test_health_and_usage(self):
        self.assertEqual(self.run_gw("--health"), (0, {"ok": True}))
        self.assertEqual(self.run_gw("api.read", "--param", "noequals")[0], 2)


if __name__ == "__main__":
    unittest.main()
