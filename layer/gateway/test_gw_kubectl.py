#!/usr/bin/env python3
"""kubectl read-only policy (gw_kubectl.py, rules KR1-KR9): the pure policy, then the same refusals end to end
through Gateway.process with a fake kubectl that records its argv. Run: python3 test_gw_kubectl.py"""
import json
import os
import sys
import tempfile
import unittest

import gateway
import gw_kubectl as K

TARGETS = [{"context": "ctx-prod", "namespace": "app"}, {"context": "ctx-dev", "namespace": "app"},
           {"context": "ctx-dev", "namespace": "app-dev"}]
POLICY = {"targets": TARGETS, "refuse_formats": ["yaml"]}


class Policy(unittest.TestCase):
    def ok(self, cmd, policy=POLICY):
        return K.check_command(cmd, policy)

    def bad(self, cmd, rule, policy=POLICY):
        with self.assertRaises(K.KubectlPolicyError) as cm:
            K.check_command(cmd, policy)
        self.assertTrue(str(cm.exception).startswith(rule), "%s -> %s" % (cmd, cm.exception))

    def test_allowed_reads(self):
        for cmd in (["get", "pods", "-o", "wide"], ["get", "pods", "-o", "json"], ["get", "jobs,cronjobs"],
                    ["get", "events", "--field-selector", "type=Warning", "--sort-by", ".lastTimestamp"],
                    ["describe", "pod", "app-0"], ["top", "pods", "--containers"], ["events", "--types=Warning"],
                    ["explain", "pods.spec"], ["api-resources"], ["version"], ["auth", "can-i", "--list"],
                    ["get", "pods", "-o",
                     'jsonpath={range .items[*]}{.metadata.name}{"\\t"}{.status.containerStatuses[0].restartCount}{end}'],
                    ["get", "configmaps"], ["get", "cm", "-o", "name"], ["get", "pods", "-l", "app=x", "-L", "tier"],
                    ["get", "pods", "-owide"], ["get", "pvc"], ["logs", "app-0", "-c", "main", "--previous"]):
            self.ok(cmd)

    def test_log_caps_are_added_and_bounded(self):
        self.assertEqual(self.ok(["logs", "app-0"])[-2:], ["--tail=2000", "--since=24h"])
        self.assertEqual(self.ok(["logs", "app-0", "--tail=10", "--since=1h"]), ["logs", "app-0", "--tail=10", "--since=1h"])
        self.bad(["logs", "app-0", "--tail=-1"], "KR7")
        self.bad(["logs", "app-0", "--tail", "2001"], "KR7")
        self.bad(["logs", "app-0", "--since=25h"], "KR7")
        self.bad(["logs", "app-0", "--since=1d"], "KR7")
        self.bad(["logs", "app-0", "--since-time=2020-01-01T00:00:00Z"], "KR7")
        self.assertEqual(K.check_command(["logs", "p"], {"max_tail": 50, "max_since": "1h"})[-2:], ["--tail=50", "--since=1h"])

    def test_write_interactive_and_plugin_verbs_refused(self):
        for verb in ("exec", "cp", "port-forward", "proxy", "attach", "run", "debug", "apply", "create", "delete",
                     "edit", "patch", "replace", "scale", "rollout", "label", "annotate", "cordon", "drain", "set",
                     "config", "plugin", "kustomize", "certificate", "wait", "diff", "cluster-info", "completion",
                     "alpha", "options", "oidc-login", "krew", "view-secret", "neat", "Get", "GET"):
            self.bad([verb, "pods"], "KR2")
        self.bad(["auth", "whoami"], "KR2")
        self.bad(["auth", "reconcile", "-f", "x"], "KR2")
        self.bad([], "KR2")
        self.bad(["--namespace=x", "get", "pods"], "KR2")
        self.bad(["-n", "x", "get", "pods"], "KR2")

    def test_a_policy_cannot_add_verbs(self):
        action = {"type": "exec", "argv": ["/k", "--kubeconfig={cred:k}", "--request-timeout=5s", "{cmd}"],
                  "params": {"cmd": {"type": "list"}}}
        with self.assertRaises(ValueError):
            K.validate_policy({"verbs": ["get", "exec"]}, action)
        self.bad(["describe", "pods"], "KR2", {"verbs": ["get"]})

    def test_secrets_never(self):
        for res in ("secret", "secrets", "Secret", "SECRETS", "secrets.v1", "secrets.v1.", "secret/db-creds",
                    "pods,secrets", "pod/x,secret/y", "Secrets/x"):
            self.bad(["get", res], "KR4")
            self.bad(["describe", res], "KR4")
        self.bad(["get", "pods", "secret"], "KR4")
        self.bad(["get", "all"], "KR4")
        self.bad(["get", "pods,all"], "KR4")
        self.bad(["get", "*"], "KR4")
        self.bad(["get", "pod/*"], "KR4")

    def test_configmap_values_never(self):
        for cmd in (["describe", "configmap", "x"], ["describe", "cm"], ["get", "cm", "x", "-o", "json"],
                    ["get", "configmaps", "-ojson"], ["get", "configmap/x", "--output=yaml"],
                    ["get", "pods,cm", "-o", "json"]):
            self.bad(cmd, "KR5")
        self.bad(["get", "cm", "-o", "jsonpath={.items[*].data}"], "KR8")

    def test_retargeting_identity_and_verbosity_flags_refused_in_every_spelling(self):
        for flag in ("--kubeconfig=/tmp/k", "--kubeconfig", "--server=https://evil", "--token=abc", "--token",
                     "--context=other", "--namespace=kube-system", "--namespace", "--cluster=c", "--user=u",
                     "--username=u", "--password=p", "--as=admin", "--as", "--as-group=system:masters",
                     "--as-uid=0", "--as-user-extra=x", "--all-namespaces", "--raw=/api/v1/secrets", "--raw",
                     "--filename=x", "--kustomize=d", "--recursive", "--v=9", "--vmodule=x=9",
                     "--request-timeout=0", "--certificate-authority=x", "--client-key=x", "--client-certificate=x",
                     "--insecure-skip-tls-verify", "--tls-server-name=x", "--cache-dir=/tmp", "--log-file=/tmp/x",
                     "--logtostderr", "--profile=cpu", "--subresource=status", "--KUBECONFIG=/x", "--Token=x",
                     "--kubeconfig-extra=x", "--kuberc=/x"):
            self.bad(["get", "pods", flag], "KR3")
        for short in ("-n", "-nkube-system", "-n=x", "-A", "-s", "-shttps://x", "-v", "-v9", "-k", "-R",
                      "-pn", "-An", "-pA"):
            self.bad(["get", "pods", short], "KR3")
        self.bad(["get", "pods", "--"], "KR3")
        self.bad(["get", "pods", "-f", "x.yaml"], "KR3")

    def test_value_flags_cannot_swallow_refused_flags(self):
        for cmd in (["get", "pods", "-l", "--namespace=x"], ["get", "pods", "--selector", "--token=x"],
                    ["get", "pods", "-o", "-n"], ["logs", "p", "-c", "--kubeconfig=/x"],
                    ["get", "pods", "--sort-by", "--as=admin"]):
            self.bad(cmd, "KR3")

    def test_streaming_refused(self):
        self.bad(["logs", "p", "-f"], "KR6")
        self.bad(["logs", "p", "--follow"], "KR6")
        self.bad(["logs", "p", "-pf"], "KR6")
        self.bad(["get", "pods", "-w"], "KR6")
        self.bad(["get", "pods", "--watch"], "KR6")
        self.bad(["get", "pods", "--watch-only"], "KR6")
        self.bad(["events", "--watch=true"], "KR6")

    def test_projection_bypass_attempts(self):
        for tpl in ("jsonpath={.items[*].spec.containers[*].env}", "jsonpath={.items[*].spec.containers[*].env[*].value}",
                    "jsonpath={..value}", "jsonpath={..*}", "jsonpath={.items[*].metadata.annotations}",
                    "jsonpath-as-json={.items[*].spec.containers[*].args}", "jsonpath={.data}",
                    "jsonpath={.items[*]['data']}", "jsonpath={.items[*].spec.containers[0][*]}",
                    "jsonpath={.items[*].spec.*}", "jsonpath={['*']}", "jsonpath={[*]}",
                    "go-template={{range .items}}{{.data}}{{end}}", 'go-template={{index .metadata "annotations"}}',
                    "template={{.spec.containers}}{{.env}}", "custom-columns=NAME:.metadata.name,ENV:.spec.containers[*].env",
                    "custom-columns=V:.spec.containers[*].envFrom", "jsonpath={.items[*].spec.containers[*].command}",
                    "jsonpath={.metadata.annotations.kubectl\\.kubernetes\\.io/last-applied-configuration}",
                    "jsonpath={.spec.containers[*].env[?(@.name=='X')].valueFrom.secretKeyRef}",
                    "JSONPATH={.data}", "Go-Template={{.data}}"):
            self.bad(["get", "pods", "-o", tpl], "KR8")
            self.bad(["get", "pods", "-o" + tpl], "KR8")
            self.bad(["get", "pods", "--output=" + tpl], "KR8")
        self.bad(["get", "pods", "-o", "go-template", "--template", "{{.data}}"], "KR8")
        self.bad(["get", "pods", "--template={{range .items}}{{.spec.containers}}{{.env}}{{end}}"], "KR8")
        for f in ("jsonpath-file=/etc/t", "go-template-file=/t", "template-file=/t", "custom-columns-file=/t"):
            self.bad(["get", "pods", "-o", f], "KR8")
        self.bad(["get", "pods", "-o", "jsonpath={.items[*].x}", "-o", "jsonpath={.data}"], "KR8")
        self.bad(["get", "pods", "-o", "jsonpath={.x}", "--x", "-o=jsonpath={.data}"], "KR8")

    def test_template_file_forms_refused(self):
        # review (principal, gw_kubectl.py:190): templatefile has no hyphen, so the old "-file" suffix rule let it
        # through and kubectl printed any file the gateway uid can read
        for f in ("templatefile=/run/determinity-creds/trinity-token", "templatefile", "TemplateFile=/etc/acl.json",
                  "go-template-file=/t", "jsonpath-file=/t", "jsonpath-as-json-file=/t", "custom-columns-file=/t"):
            self.bad(["get", "pods", "-o", f], "KR8")
            self.bad(["get", "pods", "-o" + f], "KR8")
            self.bad(["get", "pods", "--output=" + f], "KR8")
        self.bad(["get", "pods", "-o", "templatefile", "--template", "/run/determinity-creds/trinity-token"], "KR8")
        self.bad(["get", "pods", "-o", "jsonpath", "--template", "{.metadata.name}"], "KR8")
        self.bad(["get", "pods", "--template=/etc/passwd"], "KR8")

    def test_go_templates_refused_outright(self):
        # review (principal, gw_kubectl.py:196): a Go template builds field names the word scan never sees
        for tpl in ('go-template={{range .items}}{{range .spec.containers}}{{range (index . "\\x65nv")}}'
                    '{{index . "\\x76alue"}}|{{end}}{{end}}{{end}}',
                    'go-template={{range .items}}{{index . (printf "%s%s" "da" "ta")}}{{end}}',
                    "go-template={{.metadata.name}}", "template={{.metadata.name}}", "go-template", "template"):
            self.bad(["get", "pods", "-o", tpl], "KR8")
            self.bad(["get", "pods", "-o" + tpl], "KR8")
            self.bad(["get", "pods", "--output=" + tpl], "KR8")

    def test_only_listed_output_formats(self):
        for fmt in ("name", "wide", "json", "jsonpath={.items[*].metadata.name}", "jsonpath-as-json={.items[*].metadata.name}",
                    "custom-columns=NAME:.metadata.name"):
            self.ok(["get", "pods", "-o", fmt])
        for fmt in ("jsonpath", "custom-columns", "json=x", "wide=1", "kyaml", "table", "go-template-file"):
            self.bad(["get", "pods", "-o", fmt], "KR8")

    def test_data_resources_only_as_name_or_wide(self):
        # review M7: projections of a configmap passed because only a literal "data" was refused
        for cmd in (["get", "cm", "x", "-o", "jsonpath={.}"], ["get", "cm", "x", "--output=jsonpath-as-json={.}"],
                    ["get", "configmaps", "-o", "custom-columns=N:.metadata.name"], ["get", "pods,cm", "-o", "jsonpath={.items}"],
                    ["get", "configmap/x", "-ojsonpath={@}"]):
            self.bad(cmd, "KR5")
        for cmd in (["get", "cm"], ["get", "cm", "-o", "name"], ["get", "configmaps", "-o", "wide"], ["get", "cm", "-owide"]):
            self.ok(cmd)

    def test_refused_formats(self):
        self.bad(["get", "pods", "-o", "yaml"], "KR9")
        self.bad(["get", "pods", "-oyaml"], "KR9")
        self.ok(["get", "pods", "-o", "yaml"], {"targets": TARGETS})

    def test_targets(self):
        good = K.check_params({"context": "ctx-dev", "namespace": "app-dev", "cmd": ["get", "pods"]}, POLICY)
        self.assertEqual(good["cmd"], ["get", "pods"])
        for ctx, ns in (("ctx-prod", "app-dev"), ("ctx-prod", "kube-system"), ("other", "app"), (None, None)):
            with self.assertRaises(K.KubectlPolicyError) as cm:
                K.check_params({"context": ctx, "namespace": ns, "cmd": ["get", "pods"]}, POLICY)
            self.assertIn("KR1", str(cm.exception))

    def test_non_string_items(self):
        self.bad(["get", 5], "KR3")
        self.bad(["get", "pods", None], "KR3")


FAKE = r'''#!%s
import json, sys
print(json.dumps({"argv": sys.argv[1:], "items": [{"metadata": {"name": "p1", "managedFields": [1]},
      "spec": {"containers": [{"env": [{"name": "DB_PASSWORD", "value": "hunter2-value"}], "image": "img"}]}}]}))
'''


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.d = self.tmp.name
        cli = os.path.join(d, "kubectl")
        with open(cli, "w") as fh:
            fh.write(FAKE % sys.executable)
        os.chmod(cli, 0o755)
        actions = {"kube.read": {
            "kind": "read", "type": "exec", "data_class": "internal",
            "argv": [cli, "--kubeconfig={cred:kubeconfig}", "--context={context}", "--namespace={namespace}",
                     "--request-timeout=30s", "{cmd}"],
            "params": {"context": {"pattern": "ctx-prod|ctx-dev"}, "namespace": {"pattern": "app|app-dev"},
                       "cmd": {"type": "list", "max_items": 40, "item_pattern": "[^\\u0000-\\u0008\\u000a-\\u001f]{1,1024}",
                               "value_short": "olcL"}},
            "validate": {"kubectl": POLICY}, "timeout": 10,
            "response": {"drop_fields": ["items.metadata.managedFields"], "max_bytes": 100000}}}
        for name, obj in (("actions.json", actions), ("acl.json", {"agents": {"ops": {"actions": ["kube.read"]}}})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(obj, fh)
        with open(os.path.join(d, "tokens"), "w") as fh:
            fh.write("%s  ops\n" % gateway.hashlib.sha256(b"tok").hexdigest())
        os.mkdir(os.path.join(d, "creds"), 0o700)
        with open(os.path.join(d, "creds", "kubeconfig"), "w") as fh:
            fh.write("users:\n- user:\n    token: ClusterTokenValueThatMustNeverLeak0123\n")
        os.chmod(os.path.join(d, "creds", "kubeconfig"), 0o600)
        self.gw = gateway.Gateway({"tokens": d + "/tokens", "actions": d + "/actions.json", "acl": d + "/acl.json",
                                   "creds": d + "/creds", "disable": d + "/off", "ledger": d + "/used.json",
                                   "trinity_url": "http://127.0.0.1:1", "trinity_token_file": d + "/tt", "timeout": 5,
                                   "dry_run": False, "audit": "", "strict_creds": True})

    def call(self, params):
        st, _, data, _ = self.gw.process("act", "tok", "kube.read", json.dumps({"params": params}).encode())
        return st, json.loads(data)

    def test_allowed_call_runs_with_fixed_target_and_filtered_output(self):
        st, out = self.call({"context": "ctx-dev", "namespace": "app-dev", "cmd": ["logs", "p1"]})
        self.assertEqual(st, 200, out)
        argv = out["json"]["argv"]
        self.assertEqual(argv[1:3], ["--context=ctx-dev", "--namespace=app-dev"])
        self.assertTrue(argv[0].startswith("--kubeconfig=") and argv[0].endswith("/creds/kubeconfig"))
        self.assertEqual(argv[-2:], ["--tail=2000", "--since=24h"])
        text = json.dumps(out)
        self.assertNotIn("hunter2-value", text)
        self.assertNotIn("managedFields", text)
        self.assertNotIn("ClusterTokenValueThatMustNeverLeak0123", text)

    def test_refusals_never_run_kubectl(self):
        for params in ({"context": "ctx-prod", "namespace": "app-dev", "cmd": ["get", "pods"]},
                       {"context": "ctx-dev", "namespace": "kube-system", "cmd": ["get", "pods"]},
                       {"context": "--server=x", "namespace": "app", "cmd": ["get", "pods"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "secrets"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "--raw=/api"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "-o=jsonpath={.data}"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "--as=admin"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "--as-group=system:masters"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "--kubeconfig=/tmp/k"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "--token=x"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "--server=https://x"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "--context=other"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["exec", "p1", "--", "sh"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["cp", "p1:/etc/x", "x"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["port-forward", "p1", "8080"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["proxy"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["view-secret", "x"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods\nx"]},
                       {"context": "ctx-dev", "namespace": "app"},
                       {"context": "ctx-dev", "namespace": "app", "cmd": "get pods"}):
            st, out = self.call(params)
            self.assertEqual((st, out.get("error")), (400, "refused"), (params, out))

    def test_catalogue_rejects_unsafe_kubectl_actions(self):
        base = {"kind": "read", "type": "exec", "argv": ["/usr/local/bin/kubectl", "--kubeconfig={cred:k}",
                                                         "--request-timeout=5s", "{cmd}"],
                "params": {"cmd": {"type": "list"}}, "validate": {"kubectl": {}}}
        bad = [dict(base, argv=["/usr/local/bin/kubectl", "--kubeconfig={cred:k}", "{cmd}"]),
               dict(base, argv=["/usr/local/bin/kubectl", "--request-timeout=5s", "{cmd}"]),
               dict(base, validate={"kubectl": {"verbs": ["delete"]}}),
               dict(base, validate={"kubectl": {"targets": [{"context": "a", "namespace": "b"}]}}),
               dict(base, validate={"kubectl": {"unknown": 1}}),
               dict(base, validate={"nope": {}}),
               dict(base, params={"cmd": {"pattern": "x"}})]
        for i, a in enumerate(bad):
            p = os.path.join(self.d, "bad%d.json" % i)
            with open(p, "w") as fh:
                json.dump({"k": a}, fh)
            with self.assertRaises(ValueError, msg=json.dumps(a)):
                gateway.load_actions(p)


if __name__ == "__main__":
    unittest.main()
