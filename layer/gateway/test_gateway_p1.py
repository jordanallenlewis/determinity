#!/usr/bin/env python3
"""Gateway features for narrow integrations: a credential chosen by a param value from a fixed map
(credential.by_param), redacted string params, prechecks with several reads, and bounded writes
(approvals_required 0: no person in the loop, but once_per, precheck, max_per_hour, the kill switch and the ledger
all hold). Upstream and Trinity are fakes. Run: python3 test_gateway_p1.py"""
import hashlib
import json
import os
import tempfile
import unittest

import gateway

SHA = "a" * 40
MARK = "<!-- review sha=%s -->" % SHA


def actions():
    cred = {"by_param": {"param": "project", "refs": {"101": "token-a", "102": "token-b"}}, "header": "PRIVATE-TOKEN",
            "prefix": ""}
    proj = {"pattern": "101|102"}
    return {
        "mr.show": {"kind": "read", "method": "GET", "url": "https://git.example.com/api/projects/{project}/mrs/{mr}",
                    "credential": cred, "params": {"project": proj, "mr": {"pattern": "[0-9]{1,6}"}}},
        "mr.notes": {"kind": "read", "method": "GET", "url": "https://git.example.com/api/projects/{project}/mrs/{mr}/notes",
                     "credential": cred, "params": {"project": proj, "mr": {"pattern": "[0-9]{1,6}"}}},
        "mr.comment": {"kind": "write", "approvals_required": 0, "method": "POST", "describe": "Comment on {mr}",
                       "url": "https://git.example.com/api/projects/{project}/mrs/{mr}/notes", "credential": cred,
                       "body": {"body": "<!-- review sha={head_sha} -->\n{note}"},
                       "params": {"project": proj, "mr": {"pattern": "[0-9]{1,6}"}, "head_sha": {"pattern": "[0-9a-f]{40}"},
                                  "note": {"pattern": "(?s).{1,5000}", "redact": True}},
                       "once_per": "{project}:{mr}:{head_sha}", "max_per_hour": 3,
                       "precheck": [
                           {"action": "mr.show", "params": {"project": "{project}", "mr": "{mr}"},
                            "predicates": [{"path": "state", "op": "eq", "value": "opened"},
                                           {"path": "sha", "op": "eq", "value": "{head_sha}"}]},
                           {"action": "mr.notes", "params": {"project": "{project}", "mr": "{mr}"},
                            "predicates": [{"not": {"path": "", "op": "any_item", "where": [
                                {"path": "body", "op": "regex", "value": "(?s)<!-- review sha={head_sha} -->.*"}]}}]}]},
    }


class Features(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.d = self.tmp.name
        with open(d + "/actions.json", "w") as fh:
            json.dump(actions(), fh)
        with open(d + "/acl.json", "w") as fh:
            json.dump({"agents": {"ops": {"actions": list(actions())}}}, fh)
        with open(d + "/tokens", "w") as fh:
            fh.write("%s  ops\n" % hashlib.sha256(b"tok").hexdigest())
        os.mkdir(d + "/creds", 0o700)
        for ref, val in (("token-a", "PROJECT-A-TOKEN-VALUE-0001"), ("token-b", "PROJECT-B-TOKEN-VALUE-0002")):
            with open(d + "/creds/" + ref, "w") as fh:
                fh.write(val)
            os.chmod(d + "/creds/" + ref, 0o600)
        self.cfg = {"tokens": d + "/tokens", "actions": d + "/actions.json", "acl": d + "/acl.json", "creds": d + "/creds",
                    "disable": d + "/off", "ledger": d + "/used.json", "trinity_url": "http://127.0.0.1:1",
                    "trinity_token_file": d + "/tt", "timeout": 5, "dry_run": False, "audit": d + "/audit.jsonl",
                    "strict_creds": True}
        self.gw = gateway.Gateway(dict(self.cfg))
        self.sent, self.mr, self.notes = [], {"state": "opened", "sha": SHA}, []
        self.gw.send = self.fake_send
        self.gw.trinity_raise = lambda *a: self.fail("a bounded write must not raise an approval")

    def fake_send(self, method, url, headers, body):
        self.sent.append((method, url, headers, body))
        if method == "GET" and url.endswith("/notes"):
            return 200, "application/json", json.dumps(self.notes).encode()
        if method == "GET":
            return 200, "application/json", json.dumps(self.mr).encode()
        return 201, "application/json", json.dumps({"id": 9, "echo": headers.get("PRIVATE-TOKEN")}).encode()

    def call(self, action, params, route="act"):
        st, _, data, _ = self.gw.process(route, "tok", action, json.dumps({"params": params}).encode())
        return st, json.loads(data)

    def comment(self, note="Looks fine.", **over):
        return self.call("mr.comment", dict({"project": "101", "mr": "5", "head_sha": SHA, "note": note}, **over))

    def test_credential_by_param(self):
        self.assertEqual(self.call("mr.show", {"project": "101", "mr": "1"})[0], 200)
        self.assertEqual(self.call("mr.show", {"project": "102", "mr": "1"})[0], 200)
        self.assertEqual([s[2]["PRIVATE-TOKEN"] for s in self.sent], ["PROJECT-A-TOKEN-VALUE-0001", "PROJECT-B-TOKEN-VALUE-0002"])
        self.assertEqual(self.call("mr.show", {"project": "103", "mr": "1"})[0], 400)  # the pattern refuses it first
        self.assertEqual(len(self.sent), 2)

    def test_both_held_tokens_are_masked_in_answers(self):
        st, out = self.comment()
        self.assertEqual(st, 201, out)
        self.assertEqual(out["echo"], "[redacted]")

    def test_by_param_without_a_mapping_is_refused_at_call_time(self):
        a = actions()
        a["mr.show"]["params"]["project"] = {"pattern": "10[0-9]"}
        with open(self.d + "/actions.json", "w") as fh:
            json.dump(a, fh)
        gw = gateway.Gateway(dict(self.cfg))
        gw.send = self.fake_send
        st, _, data, _ = gw.process("act", "tok", "mr.show", json.dumps({"params": {"project": "109", "mr": "1"}}).encode())
        self.assertEqual(st, 403, data)
        self.assertEqual(self.sent, [])

    def test_bounded_write_posts_once_with_the_gateways_marker_and_a_redacted_body(self):
        st, out = self.comment("Fine. leaked DB_PASSWORD=hunter2value and glpat-" + "x" * 20)
        self.assertEqual(st, 201, out)
        posted = json.loads(self.sent[-1][3])["body"]
        self.assertTrue(posted.startswith(MARK + "\n"), posted)
        self.assertNotIn("hunter2value", posted)
        self.assertNotIn("glpat-", posted)
        self.assertEqual(self.comment()[0], 409)  # once_per: one note per head sha
        self.assertEqual(sum(1 for s in self.sent if s[0] == "POST"), 1)

    def test_bounded_write_prechecks(self):
        self.mr = {"state": "merged", "sha": SHA}
        st, out = self.comment()
        self.assertEqual(st, 409, out)
        self.assertIn("mr.show", out["reason"])
        self.mr = {"state": "opened", "sha": "b" * 40}
        self.assertEqual(self.comment()[0], 409)
        self.mr = {"state": "opened", "sha": SHA}
        self.notes = [{"body": "older"}, {"body": MARK + "\nposted by hand before the gateway existed"}]
        st, out = self.comment()
        self.assertEqual(st, 409, out)
        self.assertIn("mr.notes", out["reason"])
        self.assertFalse([s for s in self.sent if s[0] == "POST"])

    def test_bounded_write_kill_switch_and_hourly_cap(self):
        open(self.d + "/off", "w").close()
        self.assertEqual(self.comment()[0], 503)
        os.remove(self.d + "/off")
        for i in range(3):
            sha = ("%x" % (i + 1)) * 40
            self.mr = {"state": "opened", "sha": sha}
            self.assertEqual(self.comment(head_sha=sha)[0], 201)
        self.mr = {"state": "opened", "sha": "9" * 40}
        self.assertEqual(self.comment(head_sha="9" * 40)[0], 429)

    def test_bounded_write_plan_raises_nothing(self):
        st, out = self.call(
            "mr.comment", {"project": "101", "mr": "5", "head_sha": SHA, "note": "x"}, route="plan")
        self.assertEqual(st, 200, out)
        self.assertFalse(out["needs_approval"])
        self.assertEqual(out["precheck"], "pass")
        self.assertNotIn("plan_id", out)

    def test_bounded_write_is_audited_as_approved_before_it_runs(self):
        self.comment()
        with open(self.d + "/audit.jsonl") as fh:
            events = [json.loads(l) for l in fh]
        self.assertIn("approved", [e.get("decision") for e in events])

    def test_catalogue_rules(self):
        bad = []
        a = actions()["mr.comment"]
        for drop in ("once_per", "precheck", "max_per_hour"):
            b = dict(a)
            del b[drop]
            bad.append(b)
        bad.append(dict(a, approvals_required=4))
        bad.append(dict(actions()["mr.show"], credential={"by_param": {"param": "nope", "refs": {"1": "t"}}}))
        bad.append(dict(actions()["mr.show"], credential={"by_param": {"param": "project", "refs": {"1": "../t"}}}))
        bad.append(dict(actions()["mr.show"], credential={"header": "X"}))
        bad.append(dict(actions()["mr.show"], params={"project": {"pattern": "1"}, "mr": {"pattern": "1", "redact": "yes"}}))
        for i, b in enumerate(bad):
            cat = actions()
            cat["mr.comment"] = b
            p = "%s/bad%d.json" % (self.d, i)
            with open(p, "w") as fh:
                json.dump(cat, fh)
            with self.assertRaises(ValueError, msg=json.dumps(b)[:200]):
                gateway.load_actions(p)

    def test_schema_accepts_the_new_fields_and_check_warns_about_bounded_writes(self):
        import gw_schema
        errs = gw_schema.validate_file(self.d + "/actions.json", os.path.join(os.path.dirname(gateway.__file__), "actions.schema.json"))
        self.assertEqual(errs, [])
        lines = []
        gateway.check_config(dict(self.cfg, require_answerer=True, identity="token", self_principals=["gw"]), out=lines.append)
        self.assertTrue(any("approvals_required 0" in l for l in lines), lines)


if __name__ == "__main__":
    unittest.main()
