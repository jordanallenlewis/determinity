#!/usr/bin/env python3
"""The gateway's optional audit log (GATEWAY_AUDIT -> lib/audit.py). Reuses test_gateway's fixtures.
Run: python3 test_gateway_audit.py"""
import importlib.util
import json
import os
import sys
import unittest

import gateway
import test_gateway as tg

LIB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib", "audit.py")
spec = importlib.util.spec_from_file_location("determinity_audit_t", LIB)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class GatewayAuditTest(unittest.TestCase):
    # borrow the fixtures without re-running test_gateway's own tests
    plan, approved_plan, call, answer, fake_trinity, fake_raise = (
        tg.GatewayTest.plan, tg.GatewayTest.approved_plan, tg.GatewayTest.call, tg.GatewayTest.answer,
        tg.GatewayTest.fake_trinity, tg.GatewayTest.fake_raise)
    SVC = tg.GatewayTest.SVC

    def setUp(self):
        tg.GatewayTest.setUp(self)
        self.addCleanup(self.tmp.cleanup)
        self.audit_path = os.path.join(self.tmp.name, "audit.jsonl")
        self.cfg["audit"] = self.audit_path
        self.gw = gateway.Gateway(self.cfg)
        self.gw.send = lambda m, u, h, b: (self.sent.append((m, u, h, b)) or (201, "application/json", b'{"ok":1}'))
        self.gw.trinity_get = self.fake_trinity
        self.gw.trinity_raise = self.fake_raise

    def events(self):
        if not os.path.exists(self.audit_path):
            return []
        with open(self.audit_path) as fh:
            return [json.loads(x) for x in fh]

    def test_unset_means_no_audit_file(self):
        cfg = dict(self.cfg, audit="")
        gw = gateway.Gateway(cfg)
        gw.send = lambda *a: (200, "application/json", b"{}")
        st, _, _, _ = gw.process("act", tg.TOKEN_B, "weather.read", json.dumps({"params": {"lat": "1", "lon": "2"}}).encode())
        self.assertEqual(st, 200)
        self.assertIsNone(gw.audit)
        self.assertFalse(os.path.exists(self.audit_path))

    def test_read_call_is_audited(self):
        st, _, _ = self.call(tg.TOKEN_B, "weather.read", {"params": {"lat": "1.5", "lon": "-2"}})
        self.assertEqual(st, 201)
        (ev,) = self.events()
        self.assertEqual((ev["component"], ev["actor"], ev["agent"], ev["action"], ev["decision"], ev["upstream_status"]),
                         ("gateway", "agent:agent-b", "agent-b", "weather.read", "allow", 201))
        self.assertEqual(ev["params_sha256"], gateway.plan_hash("weather.read", {"lat": "1.5", "lon": "-2"}))
        self.assertTrue(audit.verify([self.audit_path])["ok"])

    def test_refusals_are_audited(self):
        self.assertEqual(self.call("nope", "weather.read", {"params": {}})[0], 401)
        self.assertEqual(self.call(tg.TOKEN_B, "service.restart", dict(self.SVC, plan_id="x"))[0], 403)
        evs = self.events()
        self.assertEqual([(e["actor"], e["decision"], e["upstream_status"]) for e in evs],
                         [("unauthenticated", "refuse", None), ("agent:agent-b", "refuse", None)])

    def test_write_records_ask_answerer_and_an_approved_event_first(self):
        pid = self.plan()["plan_id"]
        iid = [k for k in self.items][0]
        self.items[iid].update(status="responded", response="Approve", responded_by_id="user-7")
        st, _, _ = self.call(tg.TOKEN_A, "service.restart", dict(self.SVC, plan_id=pid))
        self.assertEqual(st, 201)
        evs = self.events()
        self.assertEqual([e["decision"] for e in evs], ["plan", "approved", "allow"])
        self.assertEqual(evs[0]["ask_id"], iid)
        self.assertEqual((evs[1]["ask_id"], evs[1]["answerer"], evs[1]["upstream_status"]), (iid, "user-7", None))
        self.assertEqual((evs[2]["answerer"], evs[2]["upstream_status"]), ("user-7", 201))
        self.assertTrue(audit.verify([self.audit_path])["ok"])

    def test_secret_values_never_in_audit(self):
        pid = self.plan("deploy.rollback", {"env": "prod", "code": "4321"})["plan_id"]
        self.answer([k for k in self.items][0])
        self.call(tg.TOKEN_A, "deploy.rollback", {"params": {"env": "prod", "code": "4321"}, "plan_id": pid})
        with open(self.audit_path) as fh:
            self.assertNotIn("4321", fh.read())

    def test_write_refused_when_audit_cannot_be_written(self):
        pid = self.approved_plan()
        with open(self.audit_path, "a") as fh:
            fh.write("garbage without newline")  # the writer refuses to extend a damaged chain
        st, data, _ = self.call(tg.TOKEN_A, "service.restart", dict(self.SVC, plan_id=pid))
        self.assertEqual(st, 503, data)
        self.assertIn("audit", json.loads(data)["reason"])
        self.assertEqual(self.sent, [])
        self.assertFalse(self.gw.used(pid), "a refused write must not burn the approval")

    def test_read_answer_stands_if_audit_fails(self):
        with open(self.audit_path, "w") as fh:
            fh.write("garbage")
        st, _, _ = self.call(tg.TOKEN_B, "weather.read", {"params": {"lat": "1", "lon": "2"}})
        self.assertEqual(st, 201)

    def test_missing_lib_fails_at_start(self):
        old = os.environ.get("DETERMINITY_LIB")
        os.environ["DETERMINITY_LIB"] = self.tmp.name
        try:
            with unittest.mock.patch.object(gateway.os.path, "realpath", return_value="/nonexistent/x/gateway.py"), \
                 unittest.mock.patch.object(gateway.os.path, "isfile", side_effect=lambda p: False):
                with self.assertRaises(RuntimeError):
                    gateway.Gateway(self.cfg)
        finally:
            if old is None:
                os.environ.pop("DETERMINITY_LIB", None)
            else:
                os.environ["DETERMINITY_LIB"] = old

    def test_config_reads_gateway_audit(self):
        os.environ["GATEWAY_AUDIT"] = "/var/lib/determinity/gateway/audit.jsonl"
        try:
            self.assertEqual(gateway.config()["audit"], "/var/lib/determinity/gateway/audit.jsonl")
        finally:
            del os.environ["GATEWAY_AUDIT"]
        os.environ.pop("GATEWAY_AUDIT", None)
        self.assertEqual(gateway.config()["audit"], "/var/lib/determinity/gateway/audit.jsonl")  # on by default
        for off in ("off", "", "none"):
            os.environ["GATEWAY_AUDIT"] = off
            try:
                self.assertEqual(gateway.config()["audit"], "")
            finally:
                del os.environ["GATEWAY_AUDIT"]


import unittest.mock  # noqa: E402

if __name__ == "__main__":
    unittest.main()
