#!/usr/bin/env python3
"""Unit tests for the gateway's policy modules: response filters, SQL policy, exec argv rules, predicates and the
JSON Schema validator. Pure functions; no network. Run: python3 test_gw_policy.py"""
import json
import os
import sys
import tempfile
import time
import unittest

import gw_exec
import gw_filters as F
import gw_predicates as P
import gw_schema
import gw_sql as S

HERE = os.path.dirname(os.path.abspath(__file__))


class Filters(unittest.TestCase):
    def test_secret_keys_are_masked_whatever_the_type(self):
        body = {"name": "svc", "password": "hunter22", "apiKey": "k-1234567", "auth": {"token": "abc"},
                "Authorization": "Basic Zm9vOmJhcg==", "client_secret": ["x"], "num_tokens": 5, "tokenizer": "bpe",
                "nested": [{"accessToken": "zzz", "keep": 1}]}
        out = F.filter_json(body, {})
        self.assertEqual(out["password"], F.MASK)
        self.assertEqual(out["apiKey"], F.MASK)
        self.assertEqual(out["auth"]["token"], F.MASK)
        self.assertEqual(out["Authorization"], F.MASK)
        self.assertEqual(out["client_secret"], F.MASK)
        self.assertEqual(out["nested"][0], {"accessToken": F.MASK, "keep": 1})
        self.assertEqual((out["num_tokens"], out["tokenizer"], out["name"]), (5, "bpe", "svc"))

    def test_credential_shaped_values_in_text(self):
        samples = ["Authorization: Bearer abcdefghijklmnop", "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJl",
                   "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
                   "token ghp_" + "a" * 36, "glpat-" + "b" * 20, "AKIA" + "C" * 16, "password: s3cr3t!",
                   "PASSWORD=topsecret", "ALTER USER x IDENTIFIED BY 'p@ss'", "postgres://app:pw123@db.example.com/x",
                   "secret = \"quoted value\""]
        for s in samples:
            out = F.redact_text(s)
            self.assertIn(F.MASK, out, s)
        self.assertNotIn("s3cr3t", F.redact_text("password: s3cr3t!"))
        self.assertNotIn("pw123", F.redact_text("postgres://app:pw123@db.example.com/x"))
        self.assertEqual(F.redact_text("pods are Running, 3 restarts"), "pods are Running, 3 restarts")

    def test_held_credentials_are_masked_even_when_not_shaped(self):
        lits = F.literals_from(["plainvalue-nobody-would-guess", "apiVersion: v1\nusers:\n- user:\n    token: Q2xpZW50VG9rZW5WYWx1ZQ\n"])
        out = F.filter_json({"echo": "you sent plainvalue-nobody-would-guess", "x": "Q2xpZW50VG9rZW5WYWx1ZQ"}, {}, lits)
        self.assertNotIn("plainvalue-nobody-would-guess", json.dumps(out))
        self.assertNotIn("Q2xpZW50VG9rZW5WYWx1ZQ", json.dumps(out))

    def test_drop_and_keep_fields(self):
        body = {"items": [{"metadata": {"name": "a", "annotations": {"x": "1"}}, "spec": {"env": [1], "image": "i"}},
                          {"metadata": {"name": "b"}, "spec": {"env": [2]}}], "rows": [[1, 2]]}
        out = F.filter_json(body, {"drop_fields": ["rows", "items.spec.env", "*.metadata.annotations"], "redact": False})
        self.assertNotIn("rows", out)
        self.assertEqual(out["items"][0], {"metadata": {"name": "a"}, "spec": {"image": "i"}})
        kept = F.filter_json(body, {"keep_fields": ["items.metadata.name"]})
        self.assertEqual(kept, {"items": [{"metadata": {"name": "a"}}, {"metadata": {"name": "b"}}]})
        self.assertEqual(body["rows"], [[1, 2]], "the input is not modified")

    def test_size_caps_and_binary(self):
        with self.assertRaises(F.FilterError):
            F.filter_body(json.dumps({"a": "x" * 500}).encode(), "application/json", {"max_bytes": 100})
        out, _ = F.filter_body(b"y" * 500, "text/plain", {"max_bytes": 100})
        self.assertTrue(out.endswith(b"[truncated by the gateway]"))
        with self.assertRaises(F.FilterError):
            F.filter_body(b"\xff\xfe\x00", "application/octet-stream", {})
        self.assertEqual(F.filter_body(b"\xff", "image/png", {"allow_binary": True})[0], b"\xff")

    def test_credential_named_pairs(self):
        for s in ("DB_PASSWORD: hunter2value", "  - name: APP_PAT\n    value: abcdef123", '{"name": "X_SECRET_KEY", "value": "v4lue"}',
                  "GITLAB_TOKEN_X=glabcdef", "Environment:\n  AWS_SECRET_ACCESS_KEY:  zzzz9999"):
            out = F.redact_text(s)
            self.assertIn(F.MASK, out, s)
            for leak in ("hunter2value", "abcdef123", "v4lue", "glabcdef", "zzzz9999"):
                self.assertNotIn(leak, out)
        for s in ("num_tokens: 5", "PATH: /usr/bin", "token=[redacted]", "max_secret_age: 30", "pods Running"):
            self.assertEqual(F.redact_text(s), s)
        out = F.filter_json({"env": [{"name": "API_TOKEN", "value": "v"}, {"name": "PLAIN", "value": "p"}]}, {})
        self.assertEqual(out["env"], [{"name": "API_TOKEN", "value": F.MASK}, {"name": "PLAIN", "value": "p"}])

    def test_redaction_can_be_turned_off_per_action(self):
        out, _ = F.filter_body(b'{"token": "abc"}', "application/json", {"redact": False})
        self.assertEqual(json.loads(out), {"token": "abc"})


SQL_POLICY = {"relations": ["sys.jobs", "sys.reflections", "information_schema.*"]}


class Sql(unittest.TestCase):
    def ok(self, sql, policy=SQL_POLICY):
        return S.check(sql, policy)

    def bad(self, sql, rule, policy=SQL_POLICY):
        with self.assertRaises(S.SqlPolicyError) as cm:
            S.check(sql, policy)
        self.assertIn(rule, str(cm.exception), sql)

    def test_allowed(self):
        for sql in ("SELECT job_id FROM sys.jobs WHERE status = 'FAILED'",
                    'select * from "sys"."jobs" j join sys.reflections r on j.x = r.y;',
                    "WITH recent AS (SELECT * FROM sys.jobs) SELECT count(*) FROM recent",
                    "WITH t (a, b) AS (SELECT 1, 2 FROM sys.jobs) SELECT a FROM t",
                    "SELECT EXTRACT(HOUR FROM ts) FROM sys.jobs",
                    "SELECT * FROM INFORMATION_SCHEMA.columns, sys.jobs",
                    "SELECT * FROM (SELECT * FROM sys.jobs) x",
                    "SELECT 'DELETE FROM secret.t; DROP' AS s FROM sys.jobs -- DROP TABLE x"):
            self.assertTrue(self.ok(sql), sql)

    def test_refused(self):
        self.bad("SELECT 1 FROM sys.jobs; SELECT 2 FROM sys.jobs", "Q1")
        self.bad("DELETE FROM sys.jobs", "Q2")
        self.bad("EXPLAIN SELECT * FROM sys.jobs", "Q2")
        self.bad("SELECT * INTO x FROM sys.jobs", "Q3")
        self.bad("WITH x AS (SELECT 1) UPDATE t SET a = 1", "Q3")
        self.bad("SELECT * FROM business.orders", "Q4")
        self.bad("SELECT * FROM sys.jobs JOIN business.orders ON 1 = 1", "Q4")
        self.bad("SELECT * FROM sys.jobs j JOIN sys.reflections r ON j.a = r.b, business.orders", "Q4")
        self.bad("SELECT * FROM sys.jobs, business.orders", "Q4")
        self.bad('SELECT * FROM "sys.jobs"', "Q4")  # one identifier named sys.jobs
        self.bad("SELECT * FROM sys.jobs_recent", "Q4")
        self.bad("SELECT * FROM (SELECT * FROM business.orders) x", "Q4")
        self.bad("SELECT * FROM (VALUES (1))", "Q4")
        self.bad("SELECT * FROM TABLE(foo())", "Q3")
        self.bad("SELECT * FROM unnest(x)", "Q4")
        self.bad("SELECT * FROM sys.jobs WHERE x IN (SELECT y FROM business.orders)", "Q4")
        self.bad("SELECT 'a\\' FROM business.orders --'", "Q5")  # a backslash-escaping dialect would see code
        self.bad("SELECT * FROM sys.jobs /* unterminated", "Q5")
        self.bad("SELECT * FROM (SELECT * FROM sys.jobs", "Q5")
        self.bad("SELECT * FROM sys.jobs WHERE a = 'open", "Q5")
        self.bad("SELECT * FROM recent", "Q4", dict(SQL_POLICY, allow_cte=False))
        self.bad("SELECT * FROM sys.jobs WHERE t > {{since:3h}}", "Q6")

    def test_cte_name_cannot_be_qualified(self):
        self.bad("WITH jobs AS (SELECT * FROM sys.jobs) SELECT * FROM other.jobs", "Q4")

    def test_macros(self):
        now = time.time()
        out = S.check("SELECT * FROM sys.jobs WHERE submitted_epoch_millis > {{since:3h}}", dict(SQL_POLICY, macros=True))
        n = int(out.rsplit(" ", 1)[1])
        self.assertAlmostEqual(n / 1000, now - 3 * 3600, delta=5)
        self.bad("SELECT * FROM sys.jobs WHERE t > {{since:40d}}", "Q6", dict(SQL_POLICY, macros=True))
        self.bad("SELECT * FROM sys.jobs WHERE t > {{now}}", "Q6", dict(SQL_POLICY, macros=True))

    def test_extra_forbidden_and_length(self):
        self.bad("SELECT * FROM sys.jobs LIMIT 5", "Q3", dict(SQL_POLICY, extra_forbidden=["limit"]))
        self.bad("SELECT 1 FROM sys.jobs" + " " * 50, "Q1", dict(SQL_POLICY, max_length=30))


KSPEC = {"type": "list", "max_items": 8, "item_pattern": r"[A-Za-z0-9=:,./_{}\[\]-]{1,128}",
         "refuse_long": ["--namespace", "--context", "--kubeconfig", "--server", "--token", "--as", "--all-namespaces", "--raw"],
         "refuse_long_prefixes": ["--as-", "--log"], "refuse_short": "nAsvkfw", "value_short": "olcL",
         "deny_patterns": [r"(?i)(^|,)secrets?(\.[a-z0-9.]*)?($|,|/)", r"(?i)^(all|\*)$",
                           r"(?i)(jsonpath|go-template|template|custom-columns).*\b(env|data|args|annotations)\b"]}
KACTION = {"type": "exec", "argv": ["/usr/local/bin/kubectl", "--kubeconfig={cred:kubeconfig}", "--context=ctx-a",
                                    "--namespace=ns-a", "{verb}", "{args}"],
           "params": {"verb": {"pattern": "get|describe|logs|top|events"}, "args": KSPEC},
           "caps": {"--tail": {"max": 2000, "default": 2000, "when": {"verb": "logs"}}}}


class Exec(unittest.TestCase):
    def argv(self, verb, args):
        args = gw_exec.check_list("args", args, KSPEC)
        return gw_exec.build_argv(KACTION, {"verb": verb, "args": args}, lambda r: "/run/creds/" + r)

    def test_forced_target_and_cred_path(self):
        a = self.argv("get", ["pods", "-o", "wide"])
        self.assertEqual(a[:5], ["/usr/local/bin/kubectl", "--kubeconfig=/run/creds/kubeconfig", "--context=ctx-a",
                                 "--namespace=ns-a", "get"])
        self.assertEqual(a[5:], ["pods", "-o", "wide"])

    def test_retarget_flags_refused_in_every_spelling(self):
        for bad in (["--namespace=x"], ["--NAMESPACE", "x"], ["-n", "x"], ["-pn"], ["-A"], ["--context=other"],
                    ["--kubeconfig=/tmp/k"], ["--as=admin"], ["--as-group=g"], ["--log-file=x"], ["--"],
                    ["-v9"], ["-f", "x.yaml"], ["--raw=/api"], ["-w"]):
            with self.assertRaises(gw_exec.ExecPolicyError, msg=bad):
                gw_exec.check_list("args", bad, KSPEC)

    def test_value_short_ends_the_cluster(self):
        self.assertEqual(gw_exec.check_list("args", ["-owide", "-lapp=web"], KSPEC), ["-owide", "-lapp=web"])

    def test_secrets_and_value_projection_refused(self):
        for bad in (["secrets"], ["secret/db"], ["pods,secrets"], ["Secret"], ["-o", "jsonpath={.spec.containers[*].env}"],
                    ["-ojsonpath={.data}"], ["-o", "custom-columns=X:.metadata.annotations"]):
            with self.assertRaises(gw_exec.ExecPolicyError, msg=bad):
                gw_exec.check_list("args", bad, KSPEC)

    def test_item_pattern_and_count(self):
        with self.assertRaises(gw_exec.ExecPolicyError):
            gw_exec.check_list("args", ["pods; rm -rf /"], KSPEC)
        with self.assertRaises(gw_exec.ExecPolicyError):
            gw_exec.check_list("args", ["a"] * 9, KSPEC)
        with self.assertRaises(gw_exec.ExecPolicyError):
            gw_exec.check_list("args", "pods", KSPEC)

    def test_scalar_cannot_become_a_flag(self):
        act = dict(KACTION, params={"verb": {"pattern": ".*"}, "args": KSPEC})
        with self.assertRaises(gw_exec.ExecPolicyError):
            gw_exec.build_argv(act, {"verb": "--kubeconfig=/x", "args": []}, lambda r: r)

    def test_caps(self):
        self.assertIn("--tail=2000", self.argv("logs", ["pod-a"]))
        self.assertNotIn("--tail=2000", self.argv("get", ["pods"]))
        self.assertIn("--tail=50", self.argv("logs", ["pod-a", "--tail=50"]))
        for bad in (["--tail=5000"], ["--tail", "-1"], ["--tail=1e9"]):
            with self.assertRaises(gw_exec.ExecPolicyError, msg=bad):
                self.argv("logs", ["pod-a"] + bad)

    def test_env_is_fixed_and_credval_only_in_env(self):
        env = gw_exec.build_env({"env": {"TOKEN": "{credval:t}", "CFG": "{cred:k}"}}, lambda r: "/c/" + r, lambda r: "v-" + r)
        self.assertEqual(env["TOKEN"], "v-t")
        self.assertEqual(env["CFG"], "/c/k")
        self.assertEqual(env["PATH"], gw_exec.PATH)
        self.assertNotIn("GATEWAY_TOKENS", env)

    def test_run_no_shell_no_stdin_caps_output(self):
        d = tempfile.mkdtemp()
        script = os.path.join(d, "tool")
        with open(script, "w") as fh:
            fh.write("#!%s\nimport os, sys\nprint(' '.join(sys.argv[1:]))\nprint(sorted(os.environ))\n"
                     "print(sys.stdin.read() == '')\nsys.stdout.write('z' * 5000)\n" % sys.executable)
        os.chmod(script, 0o755)
        code, out, err, trunc = gw_exec.run([script, "a;b", "$(id)"], {"PATH": gw_exec.PATH}, 10, 1024)
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith(b"a;b $(id)\n"), out[:60])  # passed literally: no shell
        self.assertTrue(trunc)
        self.assertEqual(len(out), 1024)


class Predicates(unittest.TestCase):
    JOB = {"kind": "Job", "metadata": {"name": "j1", "ownerReferences": [{"kind": "CronJob", "name": "c"}]},
           "status": {"failed": 1, "conditions": [{"type": "Complete", "status": "False"},
                                                  {"type": "Failed", "status": "True", "lastTransitionTime": "2020-01-01T00:00:00Z"}]}}

    def test_job_example(self):
        preds = [{"path": "kind", "op": "eq", "value": "Job"},
                 {"path": "metadata.name", "op": "eq", "value": "{name}"},
                 {"path": "metadata.ownerReferences.kind", "op": "contains", "value": "CronJob"},
                 {"path": "status.conditions", "op": "any_item", "where": [{"path": "type", "op": "eq", "value": "Failed"},
                                                                            {"path": "status", "op": "eq", "value": "True"},
                                                                            {"path": "lastTransitionTime", "op": "older_than_s", "value": 3600}]},
                 {"any": [{"path": "status.active", "op": "absent"}, {"path": "status.active", "op": "eq", "value": 0}]}]
        self.assertIsNone(P.first_failure(preds, self.JOB, {"name": "j1"}))
        self.assertIn("metadata.name", P.first_failure(preds, self.JOB, {"name": "other"}))
        running = json.loads(json.dumps(self.JOB))
        running["status"]["active"] = 1
        self.assertIsNotNone(P.first_failure(preds, running, {"name": "j1"}))

    def test_ops(self):
        o = {"a": 5, "b": "x", "l": [1, 2], "t": "2999-01-01T00:00:00Z", "items": [{"v": 1}, {"v": 3}]}
        E = lambda p: P.evaluate(p, o)
        self.assertTrue(E({"path": "a", "op": "gt", "value": 4}))
        self.assertFalse(E({"path": "a", "op": "lt", "value": 4}))
        self.assertTrue(E({"path": "b", "op": "in", "value": ["x", "y"]}))
        self.assertTrue(E({"path": "b", "op": "regex", "value": "[a-z]"}))
        self.assertTrue(E({"path": "missing", "op": "ne", "value": 1}))
        self.assertFalse(E({"path": "missing", "op": "eq", "value": None}))
        self.assertTrue(E({"path": "l", "op": "contains", "value": 2}))
        self.assertTrue(E({"path": "t", "op": "newer_than_s", "value": 10}))
        self.assertFalse(E({"path": "items.v", "op": "lte", "value": 2}))  # every value must hold
        self.assertTrue(E({"path": "items.1.v", "op": "eq", "value": 3}))
        self.assertTrue(E({"not": {"path": "b", "op": "eq", "value": "z"}}))
        self.assertFalse(E({"path": "b", "op": "gt", "value": 1}))  # not a number: false, never an exception

    def test_validate(self):
        P.validate({"all": [{"path": "a", "op": "eq", "value": 1}]})
        for bad in ({"path": "a", "op": "like"}, {"all": []}, {"op": "eq"}, "x"):
            with self.assertRaises(ValueError):
                P.validate(bad)


class Schema(unittest.TestCase):
    def test_subset(self):
        s = {"type": "object", "required": ["a"], "additionalProperties": False,
             "properties": {"a": {"enum": [1, 2]}, "b": {"type": "array", "items": {"type": "string", "pattern": "^x"}}}}
        self.assertEqual(gw_schema.validate({"a": 1, "b": ["xy"]}, s), [])
        errs = gw_schema.validate({"b": ["y", 3], "c": 1}, s)
        self.assertEqual(len(errs), 4, errs)

    def test_unknown_keyword_is_a_schema_error(self):
        with self.assertRaises(gw_schema.SchemaError):
            gw_schema.validate({}, {"oneOf": []})

    def test_example_files_validate(self):
        for cfg, sch in (("actions.example.json", "actions.schema.json"), ("acl.example.json", "acl.schema.json")):
            self.assertEqual(gw_schema.validate_file(os.path.join(HERE, cfg), os.path.join(HERE, sch)), [], cfg)


if __name__ == "__main__":
    unittest.main()
