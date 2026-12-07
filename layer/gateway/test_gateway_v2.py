#!/usr/bin/env python3
"""Gateway v2: exec actions, response filters, SQL policy on a param, precheck predicates, approvals hardened
(answerer checks, exact option, expiry, two approvals, once_per), data classes, identity modes, rate limits,
the unavailable answer and --check. Trinity, the upstream and the CLI are fakes. Run: python3 test_gateway_v2.py"""
import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import gateway

HERE = os.path.dirname(os.path.abspath(__file__))
TOKEN_A, TOKEN_B = "token-a-placeholder", "token-b-placeholder"
H = lambda t: hashlib.sha256(t.encode()).hexdigest()
KUBECONFIG = "apiVersion: v1\nusers:\n- name: u\n  user:\n    token: S3cr3tClusterTokenValue0123456789\n"
FAKE_CLI = r'''#!%s
import json, os, sys
args = sys.argv[1:]
state = os.environ.get("STATE", "")
if "--fail" in args:
    sys.stderr.write("error: boom password=hunter2\n"); sys.exit(1)
if "--sleep" in args:
    import time; time.sleep(5)
if args[-3:] == ["-o", "json"] or (len(args) > 2 and args[-2:] == ["-o", "json"]):
    print(open(state).read()); sys.exit(0)
if "delete" in args:
    open(state + ".deleted", "a").write(" ".join(args) + "\n"); print("job deleted"); sys.exit(0)
kc = [a.split("=", 1)[1] for a in args if a.startswith("--kubeconfig=")]
print(json.dumps({"argv": args, "kubeconfig": open(kc[0]).read() if kc else None, "env": sorted(os.environ),
                  "items": [{"metadata": {"name": "p1", "annotations": {"a": "b"}}, "spec": {"containers": [{"env": [{"name": "X", "value": "y"}]}]}}]}))
'''
JOB_FAILED = {"kind": "Job", "metadata": {"name": "job-1", "namespace": "ns-a", "ownerReferences": [{"kind": "CronJob"}]},
              "status": {"conditions": [{"type": "Failed", "status": "True", "lastTransitionTime": "2020-01-01T00:00:00Z"}]}}


def put(path, obj, mode=0o600):
    with open(path, "w") as fh:
        fh.write(obj if isinstance(obj, str) else json.dumps(obj))
    os.chmod(path, mode)


class Base(unittest.TestCase):
    def actions(self):
        cli = self.cli
        kargs = {"type": "list", "optional": True, "max_items": 8, "item_pattern": r"[A-Za-z0-9=:,./_{}\[\]-]{1,128}",
                 "refuse_long": ["--namespace", "--context", "--kubeconfig"], "refuse_short": "nA", "value_short": "o",
                 "deny_patterns": [r"(?i)(^|,)secrets?(\.[a-z0-9.]*)?($|,|/)"]}
        common = {"env": {"STATE": self.state}, "timeout": 2}
        return {
            "k8s.read": dict(common, kind="read", type="exec", data_class="internal",
                             argv=[cli, "--kubeconfig={cred:kubeconfig}", "--context=ctx-a", "--namespace=ns-a", "{verb}", "{args}"],
                             params={"verb": {"pattern": "get|logs"}, "args": kargs},
                             response={"drop_fields": ["items.metadata.annotations", "items.spec.containers.env"]}),
            "k8s.job.get": dict(common, kind="read", type="exec", data_class="metadata",
                                argv=[cli, "--kubeconfig={cred:kubeconfig}", "get", "job", "{name}", "-o", "json"],
                                params={"name": {"pattern": "[a-z0-9-]{1,63}"}}),
            "k8s.job.delete": dict(common, kind="write", type="exec", data_class="metadata", describe="Delete Job {name}",
                                   argv=[cli, "--kubeconfig={cred:kubeconfig}", "delete", "job", "{name}"],
                                   params={"name": {"pattern": "[a-z0-9-]{1,63}"}},
                                   precheck={"action": "k8s.job.get", "params": {"name": "{name}"}, "predicates": [
                                       {"path": "metadata.name", "op": "eq", "value": "{name}"},
                                       {"path": "status.conditions", "op": "any_item", "where": [
                                           {"path": "type", "op": "eq", "value": "Failed"}, {"path": "status", "op": "eq", "value": "True"}]},
                                       {"path": "status.active", "op": "absent"}]}),
            "api.read": {"kind": "read", "method": "GET", "url": "https://api.example.com/v1/things/{id}", "data_class": "internal",
                         "credential": {"ref": "api-key"}, "params": {"id": {"pattern": "[a-z0-9]{1,16}"}},
                         "response": {"drop_fields": ["rows"], "max_bytes": 2000}},
            "sql.query": {"kind": "read", "method": "POST", "url": "https://sql.example.com/api/sql", "data_class": "metadata",
                          "credential": {"ref": "api-key"}, "body": {"sql": "{sql}", "fixed": True},
                          "params": {"sql": {"pattern": "(?s).{1,5000}", "validate": {"sql": {"relations": ["sys.jobs"], "macros": True}}}}},
            "orders.read": {"kind": "read", "method": "GET", "url": "https://api.example.com/v1/orders", "data_class": "business"},
            "off.read": {"kind": "read", "method": "GET", "url": "https://api.example.com/v1/off", "enabled": False},
            "note.post": {"kind": "write", "method": "POST", "url": "https://git.example.com/api/notes/{mr}", "data_class": "internal",
                          "describe": "Post a note on {mr} for {sha}", "body": {"body": "{note}"}, "credential": {"ref": "api-key"},
                          "params": {"mr": {"pattern": "[0-9]{1,6}"}, "sha": {"pattern": "[0-9a-f]{7,40}"}, "note": {"pattern": "(?s).{1,500}"}},
                          "once_per": "{mr}:{sha}"},
            "prod.change": {"kind": "write", "method": "POST", "url": "https://api.example.com/v1/change/{id}", "approvals_required": 2,
                            "describe": "Change {id} in production", "params": {"id": {"pattern": "[a-z0-9]{1,16}"}}},
        }

    def acl(self):
        return {"agents": {
            "agent-a": {"actions": list(self.actions()), "sources": ["10.0.0.5"], "trinity_principals": ["svc-agents"],
                        "action_rate": {"api.read": {"per_minute": 3}}},
            "agent-b": {"actions": ["api.read", "orders.read", "k8s.job.get"], "clearance": ["metadata", "internal", "business"],
                        "sources": ["10.0.0.6"], "rate": {"per_minute": 4}},
            "agent-c": {"actions": ["api.read", "k8s.job.get"], "clearance": ["metadata"]}}}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.d = self.tmp.name
        self.cli = os.path.join(d, "fake-kubectl")
        put(self.cli, FAKE_CLI % sys.executable, 0o755)
        self.state = os.path.join(d, "job.json")
        put(self.state, JOB_FAILED)
        put(d + "/actions.json", self.actions())
        put(d + "/acl.json", self.acl())
        put(d + "/tokens", "%s  agent-a\n%s  agent-b\n%s  agent-c\n" % (H(TOKEN_A), H(TOKEN_B), H("token-c")))
        os.mkdir(d + "/creds", 0o700)
        put(d + "/creds/kubeconfig", KUBECONFIG)
        put(d + "/creds/api-key", "UPSTREAM-API-KEY-VALUE-123")
        self.cfg = {"tokens": d + "/tokens", "actions": d + "/actions.json", "acl": d + "/acl.json", "creds": d + "/creds",
                    "disable": d + "/gateway.disable", "ledger": d + "/used.json", "plans": d + "/plans.json",
                    "trinity_url": "http://127.0.0.1:1", "trinity_token_file": d + "/tt", "timeout": 5, "dry_run": False,
                    "plan_ttl": 3600, "plan_max_per_hour": 50, "self_principals": ["gateway-svc", "gateway@example.com"],
                    "strict_creds": True, "audit": d + "/audit.jsonl"}
        self.make()

    def make(self, **over):
        self.gw = gateway.Gateway(dict(self.cfg, **over))
        self.sent, self.items, self.raised = [], {}, []
        self.reply = (200, "application/json", b'{"ok": 1}')
        self.gw.send = self.fake_send
        self.gw.trinity_get = lambda iid: self.items[str(iid)]
        self.gw.trinity_raise = self.fake_raise
        return self.gw

    def fake_send(self, method, url, headers, body):
        self.sent.append((method, url, headers, body))
        return self.reply

    def fake_raise(self, agent, ask):
        self.raised.append((agent, ask))
        iid = "item-%d" % (len(self.items) + 1)
        self.items[iid] = {"id": iid, "agent_name": agent, "request_id": ask["request_id"], "type": "approval",
                           "status": "pending", "response": None, "title": ask["title"], "question": ask["question"],
                           "options": ask["options"], "expires_at": None}
        return {"status": "created", "id": iid, "request_id": ask["request_id"]}

    def call(self, action, params, token=TOKEN_A, route="act", plan_id=None, ip=None):
        body = {"params": params}
        if plan_id:
            body["plan_id"] = plan_id
        st, _, data, info = self.gw.process(route, token, action, json.dumps(body).encode(), source_ip=ip)
        return st, json.loads(data), info

    def approve(self, iid, by="person-1", response="Approve", **extra):
        self.items[iid].update(status="responded", response=response, responded_by_id=by, **extra)

    def plan(self, action, params, token=TOKEN_A):
        st, body, _ = self.call(action, params, token, route="plan")
        self.assertEqual(st, 200, body)
        return body


class DataClassAndIdentity(Base):
    def test_business_data_needs_explicit_clearance(self):
        st, body, _ = self.call("orders.read", {}, token=TOKEN_B)
        self.assertEqual(st, 200, body)
        self.make()
        acl = self.acl()
        acl["agents"]["agent-a"]["actions"].append("orders.read")
        put(self.d + "/acl.json", acl)
        self.make()
        st, body, _ = self.call("orders.read", {})
        self.assertEqual((st, body["error"]), (403, "refused"))
        self.assertIn("not cleared for business", body["reason"])
        self.assertEqual(self.sent, [])

    def test_metadata_only_agent_cannot_read_internal(self):
        st, body, _ = self.call("api.read", {"id": "x"}, token="token-c")
        self.assertEqual(st, 403)
        self.assertEqual(self.call("k8s.job.get", {"name": "job-1"}, token="token-c")[0], 200)

    def test_default_clearance_for_legacy_acl(self):
        acl, prof = gateway.load_acl(self.d + "/acl.json")
        self.assertEqual(prof["agent-a"]["clearance"], {"metadata", "internal"})
        put(self.d + "/legacy.json", {"x": ["api.read"]})
        acl, prof = gateway.load_acl(self.d + "/legacy.json")
        self.assertEqual((acl, prof["x"]["clearance"]), ({"x": ["api.read"]}, {"metadata", "internal"}))

    def test_disabled_action(self):
        acl = self.acl()
        acl["agents"]["agent-a"]["actions"].append("off.read")
        put(self.d + "/acl.json", acl)
        self.make()
        st, body, _ = self.call("off.read", {})
        self.assertEqual(st, 403)
        self.assertIn("switched off", body["reason"])

    def test_source_ip_identity(self):
        self.make(identity="source_ip")
        self.assertEqual(self.call("api.read", {"id": "x"}, token="", ip="10.0.0.5")[2]["agent"], "agent-a")
        self.assertEqual(self.call("api.read", {"id": "x"}, token=TOKEN_A, ip="10.0.0.99")[0], 401)

    def test_token_and_source_ip_must_agree(self):
        self.make(identity="token+source_ip")
        self.assertEqual(self.call("api.read", {"id": "x"}, ip="10.0.0.5")[0], 200)
        st, body, _ = self.call("api.read", {"id": "x"}, ip="10.0.0.6")  # agent-a's token from agent-b's address
        self.assertEqual(st, 401, body)
        self.assertEqual(self.call("api.read", {"id": "x"}, ip=None)[0], 401)

    def test_one_address_two_agents_is_a_config_error(self):
        acl = self.acl()
        acl["agents"]["agent-b"]["sources"] = ["10.0.0.5"]
        put(self.d + "/acl.json", acl)
        with self.assertRaises(ValueError):
            gateway.Gateway(self.cfg)

    def test_bad_identity_mode(self):
        with self.assertRaises(ValueError):
            gateway.Gateway(dict(self.cfg, identity="cookie"))


class Rates(Base):
    def test_per_agent_and_per_action(self):
        for _ in range(3):
            self.assertEqual(self.call("api.read", {"id": "x"})[0], 200)
        st, body, _ = self.call("api.read", {"id": "x"})
        self.assertEqual(st, 429)
        self.assertIn("agent and action", body["reason"])
        self.assertEqual(self.call("k8s.job.get", {"name": "job-1"})[0], 200, "other actions are not affected")
        for _ in range(4):
            self.assertEqual(self.call("api.read", {"id": "y"}, token=TOKEN_B)[0], 200)
        st, body, _ = self.call("k8s.job.get", {"name": "job-1"}, token=TOKEN_B)
        self.assertEqual(st, 429)
        self.assertIn("this agent", body["reason"])


class HttpFilters(Base):
    def test_response_is_redacted_and_projected(self):
        self.reply = (200, "application/json", json.dumps({
            "name": "thing", "password": "pw", "echo": "key was UPSTREAM-API-KEY-VALUE-123", "rows": [[1, 2]],
            "note": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz"}).encode())
        st, body, _ = self.call("api.read", {"id": "x"})
        self.assertEqual(st, 200)
        text = json.dumps(body)
        self.assertNotIn("UPSTREAM-API-KEY-VALUE-123", text)
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz", text)
        self.assertEqual(body["password"], "[redacted]")
        self.assertNotIn("rows", body)
        self.assertEqual(self.sent[0][2]["Authorization"], "Bearer UPSTREAM-API-KEY-VALUE-123")

    def test_size_cap_refuses(self):
        self.reply = (200, "application/json", json.dumps({"x": "y" * 5000}).encode())
        st, body, _ = self.call("api.read", {"id": "x"})
        self.assertEqual((st, body["error"]), (502, "refused"))

    def test_binary_refused(self):
        self.reply = (200, "application/octet-stream", b"\xff\xfe\x00\x01")
        self.assertEqual(self.call("api.read", {"id": "x"})[0], 502)

    def test_upstream_unreachable_is_reported_as_unavailable(self):
        gw = self.make()
        del gw.send  # back to the real send, against a closed port
        gw.actions["api.read"]["url"] = "http://127.0.0.1:9/{id}"
        st, body, _ = self.call("api.read", {"id": "x"})
        self.assertEqual((st, body["error"]), (504, "unavailable"))


class SqlParam(Base):
    def test_allowed_sql_is_sent_in_the_fixed_body(self):
        st, body, _ = self.call("sql.query", {"sql": "SELECT * FROM sys.jobs WHERE t > {{since:1h}}"})
        self.assertEqual(st, 200, body)
        sent = json.loads(self.sent[0][3])
        self.assertEqual(sent["fixed"], True)
        self.assertNotIn("{{", sent["sql"])
        self.assertEqual(self.sent[0][0], "POST")

    def test_refused_sql_never_leaves(self):
        for sql in ("SELECT * FROM business.orders", "DELETE FROM sys.jobs", "SELECT 1 FROM sys.jobs; DROP TABLE x"):
            st, body, _ = self.call("sql.query", {"sql": sql})
            self.assertEqual(st, 400, sql)
            self.assertIn("param 'sql'", body["reason"])
        self.assertEqual(self.sent, [])

    def test_read_with_post_needs_a_body_template(self):
        put(self.d + "/bad.json", {"x": {"kind": "read", "method": "POST", "url": "https://a.example.com/"}})
        with self.assertRaises(ValueError):
            gateway.load_actions(self.d + "/bad.json")

    def test_sql_validator_needs_relations(self):
        put(self.d + "/bad.json", {"x": {"kind": "read", "method": "GET", "url": "https://a.example.com/{q}",
                                         "params": {"q": {"pattern": ".*", "validate": {"sql": {}}}}}})
        with self.assertRaises(ValueError):
            gateway.load_actions(self.d + "/bad.json")

    def test_pluggable_validator_dir(self):
        vd = os.path.join(self.d, "validators")
        os.mkdir(vd)
        put(vd + "/upper.py", "def check(value, policy):\n    if value != value.upper():\n        raise ValueError('not upper')\n    return value\n")
        acts = self.actions()
        acts["api.read"]["params"]["id"] = {"pattern": "[A-Za-z]{1,8}", "validate": {"upper": {}}}
        put(self.d + "/actions.json", acts)
        self.make(validators_dir=vd)
        self.assertEqual(self.call("api.read", {"id": "ABC"})[0], 200)
        self.assertEqual(self.call("api.read", {"id": "abc"})[0], 400)


class ExecActions(Base):
    def test_forced_argv_and_redacted_output(self):
        st, body, _ = self.call("k8s.read", {"verb": "get", "args": ["pods", "-o", "wide"]})
        self.assertEqual(st, 200, body)
        out = body["json"]
        self.assertEqual(out["argv"][1:5], ["--context=ctx-a", "--namespace=ns-a", "get", "pods"])
        self.assertTrue(out["argv"][0].startswith("--kubeconfig="))
        text = json.dumps(body)
        self.assertNotIn("S3cr3tClusterTokenValue0123456789", text)  # the credential file content, echoed, is masked
        self.assertNotIn("annotations", text)
        self.assertEqual(out["items"][0]["spec"]["containers"], [{}])  # env dropped by the action's filter
        # nothing of the gateway's own environment (macOS adds __CF_USER_TEXT_ENCODING to every process)
        self.assertEqual(set(out["env"]) - {"__CF_USER_TEXT_ENCODING"}, {"HOME", "LANG", "PATH", "STATE"})

    def test_refused_flags_and_values(self):
        for args in (["pods", "--namespace=kube-system"], ["pods", "-n", "x"], ["--context", "prod"], ["secrets"],
                     ["pods; id"], ["pods", "-A"]):
            st, body, _ = self.call("k8s.read", {"verb": "get", "args": args})
            self.assertEqual(st, 400, (args, body))
        self.assertEqual(self.call("k8s.read", {"verb": "delete", "args": ["pod", "x"]})[0], 400)

    def test_command_error_is_an_upstream_error_and_stderr_is_redacted(self):
        st, body, _ = self.call("k8s.read", {"verb": "get", "args": ["--fail"]})
        self.assertEqual(st, 502)
        self.assertEqual(body["exit_code"], 1)
        self.assertNotIn("hunter2", body["stderr"])

    def test_timeout_is_unavailable(self):
        st, body, _ = self.call("k8s.read", {"verb": "get", "args": ["--sleep"]})
        self.assertEqual((st, body["error"]), (504, "unavailable"))

    def test_world_readable_credential_refused_in_strict_mode(self):
        os.chmod(self.d + "/creds/kubeconfig", 0o644)
        st, body, _ = self.call("k8s.read", {"verb": "get", "args": ["pods"]})
        self.assertEqual(st, 503)
        self.assertIn("0600", body["reason"])

    def test_catalogue_rules_for_exec(self):
        bad = [
            {"kind": "read", "type": "exec", "argv": ["kubectl", "get"]},  # relative argv[0]
            {"kind": "read", "type": "exec", "argv": ["/bin/x", "--token={credval:t}"]},  # credval in argv
            {"kind": "read", "type": "exec", "argv": ["/bin/x", "a{args}"], "params": {"args": {"type": "list"}}},
            {"kind": "read", "type": "exec", "argv": ["/bin/x", "{nope}"]},
            {"kind": "read", "type": "exec", "argv": ["/bin/x"], "url": "https://a.example.com/"},
            {"kind": "read", "method": "GET", "url": "https://a.example.com/", "params": {"l": {"type": "list"}}},
        ]
        for a in bad:
            put(self.d + "/bad.json", {"x": a})
            with self.assertRaises((ValueError, KeyError), msg=a):
                gateway.load_actions(self.d + "/bad.json")

    def test_dry_run_shows_argv_without_credentials(self):
        self.make(dry_run=True)
        st, body, _ = self.call("k8s.read", {"verb": "get", "args": ["pods"]})
        self.assertEqual(st, 200)
        self.assertIn("--kubeconfig=[cred:kubeconfig]", body["would_run"])


class Precheck(Base):
    def test_plan_is_refused_when_the_live_state_does_not_match(self):
        put(self.state, dict(JOB_FAILED, status={"active": 1}))
        st, body, _ = self.call("k8s.job.delete", {"name": "job-1"}, route="plan")
        self.assertEqual(st, 409, body)
        self.assertIn("precheck failed", body["reason"])
        self.assertEqual(self.raised, [], "no ask is raised for a change that cannot apply")

    def test_state_changed_between_approval_and_act(self):
        p = self.plan("k8s.job.delete", {"name": "job-1"})
        self.assertEqual(p["precheck"], "pass")
        self.approve(p["queue_item_id"])
        put(self.state, dict(JOB_FAILED, status={"active": 1, "conditions": JOB_FAILED["status"]["conditions"]}))
        st, body, _ = self.call("k8s.job.delete", {"name": "job-1"}, plan_id=p["plan_id"])
        self.assertEqual(st, 409, body)
        self.assertFalse(os.path.exists(self.state + ".deleted"))
        self.assertFalse(self.gw.used(p["plan_id"]), "a refused precheck does not spend the approval")
        put(self.state, JOB_FAILED)
        st, body, _ = self.call("k8s.job.delete", {"name": "job-1"}, plan_id=p["plan_id"])
        self.assertEqual(st, 200, body)
        with open(self.state + ".deleted") as fh:
            self.assertIn("delete job job-1", fh.read())

    def test_precheck_binds_the_approved_object(self):
        st, body, _ = self.call("k8s.job.delete", {"name": "job-2"}, route="plan")  # state file describes job-1
        self.assertEqual(st, 409)
        self.assertIn("metadata.name", body["reason"])

    def test_precheck_must_name_a_read_action(self):
        acts = self.actions()
        acts["k8s.job.delete"]["precheck"]["action"] = "note.post"
        put(self.d + "/actions.json", acts)
        with self.assertRaises(ValueError):
            gateway.load_actions(self.d + "/actions.json")


class Approvals(Base):
    P = {"mr": "12", "sha": "abc1234", "note": "looks fine"}

    def planned(self, action="note.post", params=None):
        return self.plan(action, params or self.P)

    def act(self, pid, action="note.post", params=None):
        return self.call(action, params or self.P, plan_id=pid)

    def test_person_approval_works_once(self):
        p = self.planned()
        self.approve(p["queue_item_id"])
        self.assertEqual(self.act(p["plan_id"])[0], 200)
        st, body, _ = self.act(p["plan_id"])
        self.assertEqual(st, 403)

    def test_no_recorded_answerer_is_refused(self):
        p = self.planned()
        self.items[p["queue_item_id"]].update(status="responded", response="Approve")
        st, body, _ = self.act(p["plan_id"])
        self.assertEqual(st, 403)
        self.assertIn("who answered", body["reason"])

    def test_gateway_own_account_cannot_approve(self):
        for who in ("gateway-svc", "GATEWAY@example.com"):
            p = self.planned(params=dict(self.P, note="n " + who))
            self.approve(p["queue_item_id"], by=who)
            st, body, _ = self.act(p["plan_id"], params=dict(self.P, note="n " + who))
            self.assertEqual(st, 403, who)
            self.assertIn("gateway's own", body["reason"])
        self.assertEqual(self.sent, [])

    def test_requesting_agent_cannot_approve(self):
        for who in ("agent-a", "svc-agents"):
            p = self.planned(params=dict(self.P, note="n " + who))
            self.approve(p["queue_item_id"], by=who)
            st, body, _ = self.act(p["plan_id"], params=dict(self.P, note="n " + who))
            self.assertEqual(st, 403, who)
            self.assertIn("requesting agent", body["reason"])

    def test_exact_option_type_options_and_expiry(self):
        cases = [dict(response="approve"), dict(response="yes"), dict(response="Approve", type="question"),
                 dict(response="Approve", options=["Approve", "Deny", "(something else)"]),
                 dict(response="Approve", expires_at="2001-01-01T00:00:00Z"), dict(response="Approve", expires_at="garbage")]
        for i, c in enumerate(cases):
            params = dict(self.P, note="case %d" % i)
            p = self.planned(params=params)
            self.approve(p["queue_item_id"], **c)
            st, body, _ = self.act(p["plan_id"], params=params)
            self.assertEqual(st, 403, (c, body))
        self.assertEqual(self.sent, [])

    def test_unexpired_approval_passes(self):
        p = self.planned()
        self.approve(p["queue_item_id"], expires_at="2999-01-01T00:00:00Z")
        self.assertEqual(self.act(p["plan_id"])[0], 200)

    def test_two_approvals_from_different_people(self):
        params = {"id": "db1"}
        p = self.plan("prod.change", params)
        self.assertEqual(len(p["queue_item_ids"]), 2)
        self.assertEqual(len(self.raised), 2)
        self.assertTrue(self.raised[0][1]["title"].endswith("[1/2]"))
        self.assertIn("approval 2 of 2", self.raised[1][1]["question"])
        a, b = p["queue_item_ids"]
        self.approve(a, by="alice")
        st, body, _ = self.call("prod.change", params, plan_id=p["plan_id"])
        self.assertEqual(st, 403, body)  # only one answered
        self.approve(b, by="alice")
        st, body, _ = self.call("prod.change", params, plan_id=p["plan_id"])
        self.assertEqual(st, 403)
        self.assertIn("different people", body["reason"])
        self.approve(b, by="bob")
        st, body, _ = self.call("prod.change", params, plan_id=p["plan_id"])
        self.assertEqual(st, 200, body)
        self.assertEqual(self.call("prod.change", params, plan_id=p["plan_id"])[0], 403)  # single use
        with open(self.cfg["ledger"]) as fh:
            used = json.load(fh)
        self.assertIn("item:" + a, used)
        self.assertIn("item:" + b, used)

    def test_once_per_object_version(self):
        p = self.planned()
        self.approve(p["queue_item_id"])
        self.assertEqual(self.act(p["plan_id"])[0], 200)
        st, body, _ = self.call("note.post", dict(self.P, note="second note, same commit"), route="plan")
        self.assertEqual(st, 409)
        self.assertIn("already done once", body["reason"])
        self.assertEqual(self.call("note.post", dict(self.P, sha="def5678"), route="plan")[0], 200)  # a new commit

    def test_once_per_also_holds_with_two_open_plans(self):
        p1 = self.planned(params=dict(self.P, note="one"))
        p2 = self.planned(params=dict(self.P, note="two"))
        self.approve(p1["queue_item_id"])
        self.approve(p2["queue_item_id"])
        self.assertEqual(self.act(p1["plan_id"], params=dict(self.P, note="one"))[0], 200)
        st, body, _ = self.act(p2["plan_id"], params=dict(self.P, note="two"))
        self.assertEqual(st, 409, body)
        self.assertEqual(len(self.sent), 1)

    def test_effect_line_is_shown(self):
        acts = self.actions()
        acts["note.post"]["effect"] = "Adds one comment; never merges."
        put(self.d + "/actions.json", acts)
        self.make()
        self.planned()
        self.assertIn("Effect: Adds one comment; never merges.", self.raised[0][1]["question"])

    def test_audit_chain_records_everything(self):
        lib = os.path.join(HERE, "..", "..", "lib")
        sys.path.insert(0, lib)
        import audit
        p = self.planned()
        self.approve(p["queue_item_id"], by="gateway-svc")
        self.act(p["plan_id"])
        self.call("orders.read", {})
        res = audit.verify([self.cfg["audit"]])
        self.assertTrue(res["ok"], res)
        with open(self.cfg["audit"]) as fh:
            evs = [json.loads(x) for x in fh]
        self.assertEqual([e["decision"] for e in evs], ["plan", "refuse", "refuse"])


class CheckCommand(Base):
    def example_cfg(self):
        creds = os.path.join(self.d, "excreds")
        os.mkdir(creds, 0o700)
        for ref in ("kubeconfig", "kubeconfig-write", "sql-token", "gitlab-token", "gitlab-note-token", "jira-basic"):
            put(os.path.join(creds, ref), "placeholder-%s" % ref)
        return dict(self.cfg, actions=os.path.join(HERE, "actions.example.json"), acl=os.path.join(HERE, "acl.example.json"),
                    creds=creds, require_answerer=True, audit="x")

    def test_examples_check_clean(self):
        lines = []
        self.assertEqual(gateway.check_config(self.example_cfg(), lines.append), 0, lines)
        self.assertTrue(any("actions: 8" in x for x in lines), lines)

    def test_check_accepts_kubectl_describe_resources(self):
        # review r3 (principal, actions.schema.json:454): the schema did not know describe_resources
        with open(os.path.join(HERE, "actions.example.json")) as fh:
            actions = json.load(fh)
        actions["k8s.read"]["validate"]["kubectl"]["describe_resources"] = ["services", "nodes"]
        put(self.d + "/describe.json", actions)
        cfg, lines = dict(self.example_cfg(), actions=self.d + "/describe.json"), []
        self.assertEqual(gateway.check_config(cfg, lines.append), 0, lines)
        actions["k8s.read"]["validate"]["kubectl"]["describe_resources"] = [""]
        put(self.d + "/describe.json", actions)
        self.assertGreater(gateway.check_config(cfg, lines.append), 0)

    def test_loose_credential_mode_is_an_error(self):
        cfg = self.example_cfg()
        os.chmod(os.path.join(cfg["creds"], "sql-token"), 0o644)
        lines = []
        self.assertEqual(gateway.check_config(cfg, lines.append), 1)
        self.assertTrue(any("0600" in x for x in lines))

    def test_schema_errors_are_reported(self):
        put(self.d + "/bad.json", {"x": {"kind": "read", "method": "GET", "url": "https://a.example.com/", "typo_field": 1}})
        lines = []
        self.assertGreater(gateway.check_config(dict(self.cfg, actions=self.d + "/bad.json"), lines.append), 0)
        self.assertTrue(any("typo_field" in x for x in lines), lines)

    def test_missing_self_principals_warns(self):
        lines = []
        gateway.check_config(dict(self.example_cfg(), self_principals=[]), lines.append)
        self.assertTrue(any("GATEWAY_SELF_PRINCIPALS" in x for x in lines))

    def test_config_env(self):
        env = {"GATEWAY_IDENTITY": "token+source_ip", "GATEWAY_SELF_PRINCIPALS": "a, b", "GATEWAY_STRICT_CREDS": "0"}
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            c = gateway.config()
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.assertEqual((c["identity"], c["self_principals"], c["strict_creds"], c["require_answerer"]),
                         ("token+source_ip", ["a", " b"], False, True))


class OverHttp(Base):
    """The real HTTP handler: source address reaches the identity check."""

    def test_handler_passes_the_source_address(self):
        self.make(identity="token+source_ip")
        acl = self.acl()
        acl["agents"]["agent-a"]["sources"] = ["127.0.0.1"]
        put(self.d + "/acl.json", acl)
        gw = self.make(identity="token+source_ip")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), gateway.Handler)
        srv.gw = gw
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        url = "http://127.0.0.1:%d/act/api.read" % srv.server_address[1]
        req = urllib.request.Request(url, data=json.dumps({"params": {"id": "x"}}).encode(), method="POST",
                                     headers={"Authorization": "Bearer " + TOKEN_A})
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
        req = urllib.request.Request(url, data=b"{}", method="POST", headers={"Authorization": "Bearer " + TOKEN_B})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(cm.exception.code, 401)  # agent-b's registered address is not 127.0.0.1


if __name__ == "__main__":
    unittest.main()
