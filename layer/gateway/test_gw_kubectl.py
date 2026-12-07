#!/usr/bin/env python3
"""kubectl read-only policy (gw_kubectl.py, rules KR1-KR10): the pure policy, then the same refusals end to end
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
                    ["top", "pods", "--containers"], ["events", "--types=Warning"],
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

    def test_underscore_spellings_of_refused_flags_refused(self):
        # review r4 (principal, gw_kubectl.py:168): kubectl's flag parser reads "_" as "-", so --cache_dir is
        # --cache-dir. The gateway normalises the same way before any flag rule looks at the name.
        for flag in ("--cache_dir=/tmp", "--insecure_skip_tls_verify", "--request_timeout=0",
                     "--Request_Timeout=0", "--as_group=system:masters", "--log_file=/tmp/x"):
            self.bad(["get", "pods", flag], "KR3")
        self.bad(["get", "pods", "-l", "--cache_dir=/tmp"], "KR3")
        self.bad(["get", "pods", "--watch_only"], "KR6")
        self.bad(["logs", "p", "--since_time=2020-01-01T00:00:00Z"], "KR7")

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

    def test_allow_missing_template_keys_refused(self):
        # review r3 (principal C2): =false turns any missing leaf into a run-time failure, and kubectl then prints
        # the whole object on stderr. The gateway withholds that stderr (EndToEnd); the flag is refused as well.
        for tok in ("--allow-missing-template-keys=false", "--allow-missing-template-keys",
                    "--Allow-Missing-Template-Keys=true", "--allow_missing_template_keys=false",
                    "--allow_missing_template_keys"):
            self.bad(["get", "pods", "-o", "jsonpath={.items[*].status.reason}", tok], "KR8")
            self.bad(["get", "pods", tok], "KR8")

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
        self.bad(["get", "pods", "-o", "json"], "KR9", {"targets": TARGETS, "refuse_formats": ["json"]})
        self.ok(["get", "pods", "-o", "json"], {"targets": TARGETS})

    def test_yaml_refused_even_when_the_policy_does_not_list_it(self):
        # review r2 (C2 class): drop_fields filters json by structure; yaml of a pod prints env as text
        for cmd in (["get", "pods", "-o", "yaml"], ["get", "pods", "-oyaml"], ["get", "deploy", "--output=yaml"],
                    ["get", "pod", "p", "-o", "YAML"]):
            self.bad(cmd, "KR8", {"targets": TARGETS})

    def test_projection_of_a_parent_object_refused(self):
        # review r2 (principal gw_kubectl.py:210, lead M8): a path that stops at an object prints everything under
        # it, env included, in Go's map format that no redaction pattern matches; only scalar leaves may be printed
        for tpl in ("custom-columns=X:.spec", "custom-columns=X:.spec.containers[*]", "custom-columns=X:.metadata",
                    "custom-columns=X:.spec.containers", "custom-columns=X:spec", "custom-columns=X:{.spec}",
                    "custom-columns=N:.metadata.name,X:.spec.template", "custom-columns=X:.status",
                    "custom-columns=X:.spec.containers[0]", "custom-columns=X:.spec.initContainers[*]",
                    "custom-columns=X:.metadata.ownerReferences", "custom-columns=X:.spec.containers[*].ports",
                    "custom-columns=X:.items[*].spec", "custom-columns=X:@", "custom-columns=X:.",
                    "custom-columns=X:$.spec", "custom-columns=X:.spec['containers']", "custom-columns=X",
                    "jsonpath={.items[0].spec}", "jsonpath={@}", "jsonpath={$}", "jsonpath={.items[*].spec.containers}",
                    "jsonpath={.items[*].spec.containers[*]}", "jsonpath={.items}", "jsonpath={.items[*]}",
                    "jsonpath={.spec}", "jsonpath={.metadata}", "jsonpath={.items[*].metadata}",
                    "jsonpath={range .items[*]}{@}{end}", "jsonpath={range .items[*]}{.spec}{end}",
                    "jsonpath={range .items[*].spec.containers[*]}{.ports}{end}",
                    "jsonpath={range .items[*]}{range .spec.containers[*]}{.resources}{end}{end}",
                    "jsonpath={range .items[*]}{.metadata.name}", "jsonpath={.metadata.name}{end}",
                    "jsonpath={.items[*].spec.containers[?(@.name==\"web\")]}",
                    "jsonpath={.items[*].status.conditions[?(@.message==\"x\")].type}",
                    "jsonpath={.items[*].spec.containers[0,1].image}", "jsonpath={.items[*].metadata.name",
                    "jsonpath={.items[*].metadata.name}}", "jsonpath={.items[*].spec.volumes}",
                    "jsonpath-as-json={.items[*].spec}", "jsonpath-as-json={.items[*].status.containerStatuses}",
                    "jsonpath={.items[*].metadata.labels.app.x}", "jsonpath={.items[*].status.capacity}"):
            self.bad(["get", "pods", "-o", tpl], "KR8")
            self.bad(["get", "pods", "--output=" + tpl], "KR8")
        for path in (".spec", ".spec.containers[*]", "{.metadata}", ".status.containerStatuses", "@"):
            self.bad(["get", "pods", "--sort-by", path], "KR8")
            self.bad(["get", "pods", "--sort-by=" + path], "KR8")

    def test_projection_of_scalar_leaves_allowed(self):
        for tpl in ("custom-columns=NAME:.metadata.name,PHASE:.status.phase,IMG:.spec.containers[*].image",
                    "custom-columns=NAME:metadata.name,NODE:{.spec.nodeName}",
                    "custom-columns=R:.status.containerStatuses[0].restartCount,L:.metadata.labels.app",
                    "jsonpath={.items[*].metadata.name}", "jsonpath={.metadata.name}",
                    'jsonpath={range .items[*]}{.metadata.name}{"\\t"}{.status.phase}{"\\n"}{end}',
                    "jsonpath={range .items[*]}{range .spec.containers[*]}{.name}={.image} {end}{end}",
                    'jsonpath={.items[*].status.conditions[?(@.type=="Ready")].status}',
                    "jsonpath={.items[0:2].metadata.name}", "jsonpath-as-json={.items[*].metadata.labels}",
                    "jsonpath=names: { .items[*].metadata.name }"):
            self.ok(["get", "pods", "-o", tpl])
        self.ok(["get", "nodes", "-o", "custom-columns=N:.metadata.name,CPU:.status.capacity.cpu"])
        self.ok(["get", "pods", "--sort-by", "{.metadata.creationTimestamp}"])

    def test_describe_only_listed_kinds(self):
        # review r2 (lead M8): describe pods prints Environment as text; the gateway cannot filter it by structure
        for res in ("pod", "pods", "po", "pod/app-0", "deployments.apps", "deploy/x", "sts", "ds", "rs", "job",
                    "cronjob", "rc", "podtemplates", "nodes", "svc", "widgets.example.com"):
            self.bad(["describe", res], "KR10")
        self.bad(["describe", "-l", "app=x"], "KR10")
        policy = {"targets": TARGETS, "describe_resources": ["nodes", "svc", "pods"]}
        self.ok(["describe", "nodes", "n1"], policy)
        self.ok(["describe", "svc/web"], policy)
        self.bad(["describe", "pods"], "KR10", policy)  # never, even when listed
        self.bad(["describe", "nodes/x", "pod/y"], "KR10", policy)  # review r3 (lead L1): every TYPE/NAME is checked
        # review r3 (principal, gw_kubectl.py:451): the whole type is compared, not the part before the first dot
        policy = {"targets": TARGETS, "describe_resources": ["services"]}
        self.ok(["describe", "services", "web"], policy)
        self.ok(["describe", "services/web"], policy)
        for cmd in (["describe", "services.serving.knative.dev", "hello"], ["describe", "services.v1.serving.knative.dev", "hello"],
                    ["describe", "services.serving.knative.dev/hello"], ["describe", "services/web", "services.serving.knative.dev/hello"],
                    ["describe", "services.v1", "web"], ["describe", "svc", "web"]):
            self.bad(cmd, "KR10", policy)
        action = {"type": "exec", "argv": ["/k", "--kubeconfig={cred:k}", "--request-timeout=5s", "{cmd}"],
                  "params": {"cmd": {"type": "list"}}}
        self.assertTrue(K.validate_policy({"describe_resources": ["nodes", "services"]}, action))
        for bad in (["pods"], ["Deployments"], ["deploy"], ["cronjobs"], ["secrets"], ["cm"], ["all"], ["*"],
                    "nodes", [""], [3], ["nodes.v1/x"]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                K.validate_policy({"describe_resources": bad}, action)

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
DUMP = ("error: error executing jsonpath %%r: Error executing template: array index out of bounds: index 3, length 1. "
        "Printing more information for debugging the template:\n\ttemplate was:\n\t\t{.items[3].metadata.name}\n"
        "\tobject given to jsonpath engine was:\n\t\tmap[string]interface {}{\"metadata\":map[string]interface {}"
        "{\"annotations\":map[string]interface {}{\"kubectl.kubernetes.io/last-applied-configuration\":"
        "\"{\\\"env\\\":[{\\\"name\\\":\\\"DB_PASSWORD\\\",\\\"value\\\":\\\"LASTAPPLIED-PW-8080\\\"}]}\", "
        "\"note\":\"ANNOT-SECRET-31\"}}, \"spec\":map[string]interface {}{\"args\":[]interface {}{\"--db-pass=argsecret123\"}}}\n")
args = sys.argv[1:]
jp = [a for a in args if "jsonpath=" in a]
if any(t in a for a in jp for t in ("items[3]", "name[0]", "phase>1")):
    sys.stderr.write(DUMP %% jp[0]); sys.exit(1)
if "boom" in args:  # any other failure: kubectl's stderr is never returned, whatever produced it
    sys.stderr.write("Error from server (NotFound): pods \"boom\" not found ANNOT-SECRET-31\n"); sys.exit(1)
if "dump-on-success" in args:  # defence in depth: a template dump on stderr is cut even when kubectl exits 0
    sys.stderr.write(DUMP %% "x"); print("p1"); sys.exit(0)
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

    def test_failed_kubectl_returns_a_fixed_error_not_its_stderr(self):
        # review r3 (principal C2): an accepted projection that fails at run time makes kubectl print the whole
        # object (last-applied-configuration, annotations, args) on stderr; the reply must carry none of it.
        secrets = ("LASTAPPLIED-PW-8080", "ANNOT-SECRET-31", "argsecret123", "DB_PASSWORD", "last-applied", "map[string]")
        for cmd in (["get", "pods", "-o", "jsonpath={.items[3].metadata.name}"],
                    ["get", "pods", "-o", "jsonpath={.items[*].metadata.name[0]}"],
                    ["get", "pods", "-o", "jsonpath={.items[?(@.status.phase>1)].metadata.name}"],
                    ["get", "pods", "boom"], ["get", "pods", "boom", "-o", "json"], ["logs", "boom"]):
            st, out = self.call({"context": "ctx-dev", "namespace": "app-dev", "cmd": cmd})
            self.assertEqual(st, 502, (cmd, out))
            self.assertEqual(out["exit_code"], 1, cmd)
            self.assertEqual(out["stderr"], K.FAILED_STDERR, cmd)
            text = json.dumps(out)
            for s in secrets:
                self.assertNotIn(s, text, cmd)

    def test_template_dump_is_cut_on_success_too(self):
        st, out = self.call({"context": "ctx-dev", "namespace": "app-dev", "cmd": ["get", "pods", "dump-on-success"]})
        self.assertEqual(st, 200, out)
        self.assertIn("error executing jsonpath", out["stderr"])
        self.assertNotIn("LASTAPPLIED-PW-8080", json.dumps(out))
        self.assertNotIn("ANNOT-SECRET-31", json.dumps(out))

    def test_refusals_never_run_kubectl(self):
        for params in ({"context": "ctx-prod", "namespace": "app-dev", "cmd": ["get", "pods"]},
                       {"context": "ctx-dev", "namespace": "kube-system", "cmd": ["get", "pods"]},
                       {"context": "--server=x", "namespace": "app", "cmd": ["get", "pods"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "secrets"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "--raw=/api"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "-o=jsonpath={.data}"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "-o", "custom-columns=X:.spec"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "-o", "custom-columns=X:.spec.containers[*]"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "-o", "custom-columns=X:.metadata"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "-o", "jsonpath={.items[0].spec}"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "-o", "jsonpath={@}"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "-o", "yaml"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["get", "pods", "-o", "jsonpath={.items[*].status.reason}",
                                                                       "--allow-missing-template-keys=false"]},
                       {"context": "ctx-dev", "namespace": "app", "cmd": ["describe", "pods"]},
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
