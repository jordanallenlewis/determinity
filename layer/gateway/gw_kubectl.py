"""kubectl read-only policy: an action-level validator for exec actions that run kubectl with a gateway-held
kubeconfig. Pure functions, stdlib only. Ported from a production agent's local guard so the rules hold where the
credential is, not where the agent is.

An exec action passes the whole kubectl command (verb first) as one list param and names the policy at action
level, next to its params:

  "argv": ["/usr/local/bin/kubectl", "--kubeconfig={cred:kubeconfig}", "--context={context}",
           "--namespace={namespace}", "--request-timeout=30s", "{cmd}"],
  "params": {"context": {"pattern": "ctx-a|ctx-b"}, "namespace": {"pattern": "app|app-dev"},
             "cmd": {"type": "list", "max_items": 40, "item_pattern": "[^\\u0000-\\u0008\\u000a-\\u001f]{1,1024}"}},
  "validate": {"kubectl": {"targets": [{"context": "ctx-a", "namespace": "app"},
                                       {"context": "ctx-b", "namespace": "app-dev"}]}}

Rules (each has a test in test_gw_kubectl.py; the ids are stable so a refusal names the rule):

  KR1  target: the (context, namespace) pair is one of "targets". Context and namespace come from scalar params the
       gateway places in fixed argv elements; the command itself may never name them.
  KR2  verb: the first item is one of "verbs" (default and maximum: get, describe, logs, top, events, explain,
       api-resources, version, and "auth can-i"). Every other verb, including exec, cp, port-forward, proxy, attach,
       run, debug, every write verb, config, plugin and any plugin name, is refused. A policy cannot add a verb
       outside the read set.
  KR3  flags that retarget, re-authenticate, impersonate or raise verbosity are refused anywhere, in every spelling
       (--flag, --flag=value, and inside short clusters such as -pn): -n/--namespace, --context, --kubeconfig,
       -s/--server, --token, --as, --as-group, --as-uid (and any --as-*), --user, --username, --password, --cluster,
       -A/--all-namespaces, certificate and TLS flags, --raw, -f/--filename, -k/--kustomize, -R/--recursive,
       -v/--v/--vmodule, --request-timeout, cache, log-file and profile flags, --subresource, and a bare "--".
       A value-taking flag may not swallow a refused flag as its value.
  KR4  get and describe may not name a denied resource ("deny_resources", default secrets) in any form (secret,
       Secrets, secrets.v1, secret/name, pods,secrets), nor "all" or a wildcard.
  KR5  data-carrying resources ("data_resources", default configmaps and cm): describe is refused and get may print
       them only as a table, -o wide or -o name, so their values never leave the cluster (json, yaml and every
       projection are refused).
  KR6  no streaming: -f/--follow on logs and -w/--watch/--watch-only anywhere are refused.
  KR7  logs are capped: --tail at most "max_tail" (default 2000, appended when absent), --since at most
       "max_since" (default 24h, appended when absent); --tail=-1 and --since-time are refused.
  KR8  output formats are allowed by list: name, wide, json, yaml and the inline projections jsonpath=,
       jsonpath-as-json= and custom-columns=. Everything else is refused: go-template and template (Go templates
       can build a field name at run time, e.g. index . "\x65nv" or printf, so no scan of the text can bound
       them), templatefile, every *-file form (kubectl would print any file the gateway can read), unknown
       formats, the --template flag and --allow-missing-template-keys. The inline projections may not reach
       value-carrying fields (env, envFrom, value, valueFrom, data, stringData, binaryData, args,
       command, annotations, secretKeyRef, configMapKeyRef, token, password, last-applied-configuration, plus
       "projection_deny"), may not use recursive descent (..) or member wildcards (.* or [*] applied to an object),
       A value-only projection strips the key names that redaction relies on.
       That word scan is only the first layer: no list of words can bound what a projection reaches, because a
       projection that names a parent object (custom-columns=X:.spec, X:.spec.containers[*], X:.metadata,
       jsonpath={.items[0].spec}, {@}) makes kubectl print everything under it, env included, in Go's map format,
       which no redaction pattern matches. So every path in a jsonpath, jsonpath-as-json or custom-columns
       expression, and in --sort-by, must parse in a narrow grammar (name segments, [n], [*], [a:b] and
       [?(@.leaf op literal)] filters; {range}/{end} and "literal" blocks in jsonpath) and resolve, after a leading
       items[...] and inside every range, to a scalar leaf on PROJECTION_LEAVES (metadata.name, status.phase,
       spec.containers.image, ...). A path that stops at an object, uses @ or $ on its own, quotes a key or does
       not parse is refused. -o json, which the gateway filters structurally (drop_fields, redaction), is the way
       to read anything else. -o yaml is refused: drop_fields never sees it. A projection that fails at run time
       (an index past the end, a missing key) makes kubectl print the whole object on stderr, so the gateway never
       returns kubectl's stderr when it exits non-zero: the reply carries FAILED_STDERR instead (gateway.run_exec).
  KR9  output formats in "refuse_formats" (default: none) are refused.
  KR10 describe prints rendered text the gateway cannot filter by structure (the env of every container of pods
       and of every pod template, annotations of every kind), so it is refused unless the policy lists the
       resource type in "describe_resources" (default: none). The whole type is compared: a group- or
       version-qualified spelling (services.serving.knative.dev, services.v1) is refused even when its plural is
       listed. Pods and every kind that carries a pod template
       (deployments, replicasets, statefulsets, daemonsets, jobs, cronjobs, replicationcontrollers, podtemplates),
       secrets and configmaps can never be listed. A listed kind still prints its annotations: list only kinds
       whose annotations hold nothing secret. Use get -o json (filtered) or events for pods.
"""
import re

READ_VERBS = ("get", "describe", "logs", "top", "events", "explain", "api-resources", "version", "auth")
FORBIDDEN_LONG = frozenset({
    "--namespace", "--context", "--kubeconfig", "--server", "--token", "--as", "--as-group", "--as-uid", "--user",
    "--username", "--password", "--cluster", "--all-namespaces", "--certificate-authority", "--client-certificate",
    "--client-key", "--insecure-skip-tls-verify", "--tls-server-name", "--disable-compression", "--raw", "--filename",
    "--kustomize", "--recursive", "--v", "--vmodule", "--request-timeout", "--cache-dir", "--log-dir", "--log-file",
    "--log-file-max-size", "--alsologtostderr", "--logtostderr", "--log-backtrace-at", "--one-output", "--profile",
    "--profile-output", "--match-server-version", "--subresource", "--kuberc", "--warnings-as-errors",
})
FORBIDDEN_PREFIXES = ("--as-", "--log", "--kubeconfig", "--token", "--server", "--context", "--namespace")
FORBIDDEN_SHORT = frozenset("nAsvkR")
VALUE_SHORT = frozenset("olcL")
VALUE_LONG = frozenset({
    "--output", "--selector", "--field-selector", "--sort-by", "--template", "--label-columns", "--chunk-size",
    "--tail", "--since", "--container", "--limit-bytes", "--max-log-requests", "--types", "--for", "--api-version",
    "--api-group", "--verbs", "--pod-running-timeout",
})
STREAM_LONG = frozenset({"--follow", "--watch", "--watch-only"})
PROJECTION_FORMATS = ("jsonpath", "jsonpath-as-json", "custom-columns")  # inline only: "<format>=<expression>"
PLAIN_FORMATS = ("name", "wide", "json", "yaml")
DATA_FORMATS = ("name", "wide")  # all a data-carrying resource may be printed as (KR5)
PROJECTION_DENY = frozenset({"env", "envfrom", "value", "valuefrom", "data", "stringdata", "binarydata", "args",
                             "command", "annotations", "secretkeyref", "configmapkeyref", "token", "password",
                             "lastappliedconfiguration", "last-applied-configuration"})
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
DEFAULTS = {"deny_resources": ["secret", "secrets"], "data_resources": ["configmap", "configmaps", "cm"],
            "max_tail": 2000, "max_since": "24h", "refuse_formats": [],
            "describe_resources": []}
# KR8: the scalar leaves a projection may print, as dotted paths relative to one object (list indexes and a
# leading items[...] dropped). "x.*" allows any one name under x (a label key, a resource quantity).
PROJECTION_LEAVES = frozenset({
    "apiVersion", "kind", "type", "reason", "message", "count", "firstTimestamp", "lastTimestamp", "eventTime",
    "reportingComponent", "source.component", "involvedObject.kind", "involvedObject.name",
    "metadata.name", "metadata.namespace", "metadata.uid", "metadata.creationTimestamp",
    "metadata.deletionTimestamp", "metadata.generation", "metadata.resourceVersion", "metadata.labels",
    "metadata.labels.*", "metadata.ownerReferences.kind", "metadata.ownerReferences.name",
    "spec.nodeName", "spec.replicas", "spec.schedule", "spec.suspend", "spec.serviceAccountName",
    "spec.containers.name", "spec.containers.image", "spec.initContainers.name", "spec.initContainers.image",
    "spec.template.spec.containers.name", "spec.template.spec.containers.image",
    "spec.jobTemplate.spec.template.spec.containers.name", "spec.jobTemplate.spec.template.spec.containers.image",
    "spec.type", "spec.clusterIP", "spec.ports.name", "spec.ports.port", "spec.ports.targetPort",
    "spec.ports.nodePort", "spec.ports.protocol", "spec.unschedulable", "spec.storageClassName", "spec.volumeName",
    "spec.resources.requests.storage", "spec.capacity.storage",
    "status.phase", "status.reason", "status.message", "status.podIP", "status.hostIP", "status.startTime",
    "status.qosClass", "status.conditions.type", "status.conditions.status", "status.conditions.reason",
    "status.conditions.lastTransitionTime", "status.containerStatuses.name", "status.containerStatuses.ready",
    "status.containerStatuses.started", "status.containerStatuses.restartCount", "status.containerStatuses.image",
    "status.containerStatuses.imageID", "status.containerStatuses.state.waiting.reason",
    "status.containerStatuses.state.terminated.reason", "status.containerStatuses.state.terminated.exitCode",
    "status.containerStatuses.lastState.terminated.reason",
    "status.containerStatuses.lastState.terminated.exitCode", "status.initContainerStatuses.name",
    "status.initContainerStatuses.ready", "status.initContainerStatuses.restartCount",
    "status.replicas", "status.readyReplicas", "status.availableReplicas", "status.updatedReplicas",
    "status.unavailableReplicas", "status.observedGeneration", "status.active", "status.succeeded",
    "status.failed", "status.completionTime", "status.lastScheduleTime", "status.nodeInfo.kubeletVersion",
    "status.addresses.type", "status.addresses.address", "status.capacity.*", "status.allocatable.*",
    "status.loadBalancer.ingress.ip", "status.loadBalancer.ingress.hostname",
})
# KR10: kinds whose describe output prints container env (pods and every pod template); never describable
POD_KINDS = frozenset({
    "pod", "pods", "po", "deployment", "deployments", "deploy", "replicaset", "replicasets", "rs", "statefulset",
    "statefulsets", "sts", "daemonset", "daemonsets", "ds", "job", "jobs", "cronjob", "cronjobs", "cj",
    "replicationcontroller", "replicationcontrollers", "rc", "podtemplate", "podtemplates"})
_SEG = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_INDEX = re.compile(r"\*|-?\d+|-?\d*:-?\d*(?::-?\d+)?")
_LIT = r"(?:\"[^\"\\{}\[\]()]*\"|'[^'\\{}\[\]()]*'|-?\d+(?:\.\d+)?|true|false)"
_FILTER = re.compile(r"\?\(\s*@((?:\.[A-Za-z_][A-Za-z0-9_-]*)+)\s*(?:==|!=|<=|>=|<|>)\s*" + _LIT + r"\s*\)")
_STRING_BLOCK = re.compile(r"\"[^\"{}]*\"|'[^'{}]*'")


class KubectlPolicyError(ValueError):
    pass


# A k8s.read call whose kubectl exits non-zero answers with this text instead of kubectl's stderr (gateway.run_exec).
FAILED_STDERR = ("kubectl failed; its error text is withheld because it can carry object contents. Check the "
                 "command (a projection path that does not resolve on every object fails), or read with -o json.")
TEMPLATE_DUMP_MARK = "Printing more information for debugging the template"


def cut_template_dump(text):
    """kubectl's stderr up to its template-debug dump (the full object given to the jsonpath engine)."""
    i = text.find(TEMPLATE_DUMP_MARK)
    return text if i < 0 else text[:i]


def _err(rule, msg):
    return KubectlPolicyError("%s: %s" % (rule, msg))


def parse_duration_s(text):
    s = (text or "").strip()
    if not s or not re.fullmatch(r"(?:\d+(?:\.\d+)?(?:h|m|s|ms|us|ns))+", s):
        raise _err("KR7", "--since %r is not a duration like 1h, 30m or 90s" % (text,))
    unit = {"h": 3600, "m": 60, "s": 1, "ms": 1e-3, "us": 1e-6, "ns": 1e-9}
    return sum(float(n) * unit[u] for n, u in re.findall(r"(\d+(?:\.\d+)?)(ms|us|ns|h|m|s)", s))


def _name(tok):
    # kubectl's flag parser reads "_" as "-" (--cache_dir is --cache-dir), so every rule sees one spelling
    return tok.split("=", 1)[0].lower().replace("_", "-")


def _forbidden_long(name):
    return name in FORBIDDEN_LONG or any(name.startswith(p) for p in FORBIDDEN_PREFIXES)


def _swallow_check(val):
    if isinstance(val, str) and val.startswith("-") and len(val) > 1:
        if _forbidden_long(_name(val)) or (not val.startswith("--") and any(c in FORBIDDEN_SHORT for c in val[1:2])):
            raise _err("KR3", "%s is not allowed, not even as the value of another flag" % _name(val))


def _short_cluster(tok, verb, nxt):
    flags = []
    for k, ch in enumerate(tok[1:], start=1):
        if ch == "f":
            if verb == "logs":
                raise _err("KR6", "logs -f (follow) streams and is not allowed")
            raise _err("KR3", "-f (read objects from a file) is not allowed")
        if ch == "w":
            raise _err("KR6", "-w (watch) streams and is not allowed")
        if ch in FORBIDDEN_SHORT:
            raise _err("KR3", "-%s is not allowed; namespace, context, server and verbosity are fixed by the gateway" % ch)
        if ch in VALUE_SHORT:
            rest = tok[k + 1:]
            if rest.startswith("="):
                rest = rest[1:]
            if rest:
                flags.append(("-" + ch, rest))
                return flags, False
            if nxt is None:
                raise _err("KR3", "-%s needs a value" % ch)
            _swallow_check(nxt)
            flags.append(("-" + ch, nxt))
            return flags, True
        if ch == "=" or not re.fullmatch(r"[A-Za-z0-9]", ch):
            raise _err("KR3", "malformed flag %r" % tok[:80])
        flags.append(("-" + ch, None))
    return flags, False


def split_args(args, verb):
    """(positionals, [(flag, value)]) with KR3 and KR6 enforced on every flag."""
    pos, flags = [], []
    i = 0
    while i < len(args):
        tok = args[i]
        if not isinstance(tok, str):
            raise _err("KR3", "arguments must be strings")
        if tok == "--":
            raise _err("KR3", "a bare -- is not allowed")
        if tok.startswith("--"):
            name = _name(tok)
            if name in STREAM_LONG:
                raise _err("KR6", "%s streams and is not allowed" % name)
            if _forbidden_long(name):
                raise _err("KR3", "%s is not allowed; context, namespace, identity and verbosity are fixed by the "
                                  "gateway" % name)
            if name == "--since-time":
                raise _err("KR7", "--since-time is not allowed; use --since")
            if "=" in tok:
                flags.append((name, tok.split("=", 1)[1]))
            elif name in VALUE_LONG:
                if i + 1 >= len(args):
                    raise _err("KR3", "%s needs a value" % name)
                _swallow_check(args[i + 1])
                flags.append((name, args[i + 1]))
                i += 1
            else:
                flags.append((name, None))
        elif tok.startswith("-") and len(tok) > 1 and not re.fullmatch(r"-\d+", tok):
            got, consumed = _short_cluster(tok, verb, args[i + 1] if i + 1 < len(args) else None)
            flags.extend(got)
            if consumed:
                i += 1
        else:
            pos.append(tok)
        i += 1
    return pos, flags


def _kinds(positionals):
    for tok in positionals:
        for item in tok.split(","):
            item = item.strip().lower()
            if item:
                yield item, item.split("/", 1)[0].split(".", 1)[0]


def _outputs(flags):
    return [v for f, v in flags if f in ("-o", "--output") and v is not None]


def check_projection(flags, extra_deny=()):
    deny = PROJECTION_DENY | {str(x).lower() for x in extra_deny}
    exprs = []
    if any(f == "--template" for f, _ in flags):
        raise _err("KR8", "--template is not allowed; use -o jsonpath=<expr> or -o custom-columns=<spec>")
    if any(f == "--allow-missing-template-keys" for f, _ in flags):
        raise _err("KR8", "--allow-missing-template-keys is not allowed; a missing key prints empty by default")
    for v in _outputs(flags):
        fmt, eq, rest = v.partition("=")
        f = fmt.lower()
        if f in PLAIN_FORMATS and not eq:
            continue
        if f in PROJECTION_FORMATS and eq:
            exprs.append(rest)
            continue
        if f.endswith("-file") or f == "templatefile":
            raise _err("KR8", "-o %s reads a template file; give a jsonpath or custom-columns projection inline" % fmt[:40])
        if f in ("go-template", "template"):
            raise _err("KR8", "-o %s is not allowed: a Go template can build field names at run time, so it cannot be "
                              "checked; use -o jsonpath=<expr> or -o custom-columns=<spec>" % fmt[:40])
        raise _err("KR8", "-o %s is not an allowed output format (%s, or %s inline)" % (
            v[:40], ", ".join(PLAIN_FORMATS), "=, ".join(PROJECTION_FORMATS) + "="))
    for e in exprs:
        bad = sorted({w.lower() for w in IDENT.findall(e or "")} & deny)
        if bad:
            raise _err("KR8", "the output template reaches %s; a value-only projection of env, data, args or "
                              "annotations bypasses redaction" % ", ".join(bad))
        if ".." in e:
            raise _err("KR8", "recursive descent (..) in an output template is not allowed")
        if re.search(r"\.\*", e) or re.search(r"\[\s*['\"]\s*\*\s*['\"]\s*\]", e) or \
                re.search(r"(?<![A-Za-z0-9_])\[\s*\*\s*\]", e):
            raise _err("KR8", "a member wildcard (.* or [*] not directly after a list field name) in an output "
                              "template is not allowed")


def _parse_path(text):
    """One path in the narrow grammar KR8 accepts: [.]name then .name, [n], [*], [a:b] or [?(@.a.b op literal)].
    Returns (names, indexed, filters): the field names in order, whether each was indexed, and each filter's field
    as a full list of names. Anything else (@ or $ on its own, quoted keys, unions, escapes, ..) is refused."""
    s = text.strip()
    if s.startswith("."):
        s = s[1:]
    names, indexed, filters, i = [], [], [], 0
    while True:
        m = _SEG.match(s, i)
        if not m:
            raise _err("KR8", "the output path %r is not in the form .name.name[n] the gateway can check" % text[:80])
        names.append(m.group())
        indexed.append(False)
        i = m.end()
        while i < len(s) and s[i] == "[":
            j = s.find("]", i)
            if j < 0:
                raise _err("KR8", "the output path %r has an unclosed [" % text[:80])
            inner = s[i + 1:j].strip()
            fm = _FILTER.fullmatch(inner)
            if fm:
                filters.append(list(names) + fm.group(1)[1:].split("."))
            elif not _INDEX.fullmatch(inner):
                raise _err("KR8", "the output path %r uses [%s]; only [n], [*], [a:b] and [?(@.field op value)] are "
                                  "allowed" % (text[:80], inner[:40]))
            indexed[-1] = True
            i = j + 1
        if i == len(s):
            return names, indexed, filters
        if s[i] != ".":
            raise _err("KR8", "the output path %r is not in the form .name.name[n] the gateway can check" % text[:80])
        i += 1


def _strip_items(names, indexed):
    # a list (get pods) is {"items": [...]}: items[...] is one object, so paths below it are object paths
    if names and names[0] == "items" and indexed[0]:
        return names[1:]
    return names


def _check_leaf(path, what):
    dotted = ".".join(path)
    if dotted in PROJECTION_LEAVES or (len(path) > 1 and ".".join(path[:-1]) + ".*" in PROJECTION_LEAVES):
        return
    raise _err("KR8", "%s reaches %r, which is not a scalar field the gateway lets a projection print (a parent "
                      "object prints everything under it, env and args included); name leaf fields such as "
                      "metadata.name or status.phase, or use -o json, which is filtered" % (what, dotted or "."))


def _check_path(text, what, base=None, strip=True):
    """KR8 leaf check of one path; returns its full names (for a range base)."""
    names, indexed, filters = _parse_path(text)
    pre = list(base or [])
    if strip:
        names = _strip_items(names, indexed)
        filters = [_strip_items(f, [indexed[0]] + [False] * (len(f) - 1)) for f in filters]
    for f in filters:
        _check_leaf(pre + f, what + " (filter)")
    return pre + names


def _jsonpath_paths(expr, what):
    stack, i = [[]], 0
    while i < len(expr):
        c = expr[i]
        if c == "}":
            raise _err("KR8", "%s has an unmatched }" % what)
        if c != "{":
            i += 1
            continue
        j = expr.find("}", i)
        if j < 0:
            raise _err("KR8", "%s has an unclosed {" % what)
        body, i = expr[i + 1:j].strip(), j + 1
        if _STRING_BLOCK.fullmatch(body):
            continue
        if body == "end":
            if len(stack) == 1:
                raise _err("KR8", "%s has {end} without {range}" % what)
            stack.pop()
            continue
        m = re.fullmatch(r"range\s+(.+)", body, re.S)
        full = _check_path(m.group(1) if m else body, what, stack[-1], strip=len(stack) == 1)
        if m:
            stack.append(full)
        else:
            _check_leaf(full, what)
    if len(stack) != 1:
        raise _err("KR8", "%s has {range} without {end}" % what)


def check_projection_paths(flags):
    """KR8, second layer: every projected or sorted path resolves to a scalar leaf on PROJECTION_LEAVES."""
    for v in _outputs(flags):
        fmt, eq, rest = v.partition("=")
        f = fmt.lower()
        if f in ("jsonpath", "jsonpath-as-json") and eq:
            _jsonpath_paths(rest, "-o %s" % f)
        elif f == "custom-columns" and eq:
            for col in rest.split(","):
                head, colon, path = col.partition(":")
                if not colon or not head.strip():
                    raise _err("KR8", "custom-columns needs HEADER:.path entries (got %r)" % col[:60])
                path = path.strip()
                if path.startswith("{") and path.endswith("}"):
                    path = path[1:-1]
                _check_leaf(_check_path(path, "custom-columns", strip=False), "custom-columns")
        elif f == "yaml" and not eq:
            raise _err("KR8", "-o yaml is not allowed: the gateway filters json by structure (drop_fields), never "
                              "yaml; use -o json")
    for fl, v in flags:
        if fl == "--sort-by" and v is not None:
            path = v.strip()
            if path.startswith("{") and path.endswith("}"):
                path = path[1:-1]
            _check_leaf(_check_path(path, "--sort-by", strip=False), "--sort-by")


def _logs_caps(flags, policy):
    max_tail = int(policy.get("max_tail", DEFAULTS["max_tail"]))
    max_since = policy.get("max_since", DEFAULTS["max_since"])
    tail = [v for f, v in flags if f == "--tail"]
    since = [v for f, v in flags if f == "--since"]
    extra = []
    for v in tail:
        if not re.fullmatch(r"\d{1,9}", str(v)) or int(v) > max_tail:
            raise _err("KR7", "--tail must be a whole number between 0 and %d (got %s)" % (max_tail, v))
    if not tail:
        extra.append("--tail=%d" % max_tail)
    for v in since:
        if parse_duration_s(str(v)) > parse_duration_s(max_since):
            raise _err("KR7", "--since must be %s or less (got %s)" % (max_since, v))
    if not since:
        extra.append("--since=%s" % max_since)
    return extra


def check_command(cmd, policy=None):
    """KR2-KR9 on one kubectl command (verb first, no global flags the gateway fixes). Returns the command to run,
    with log caps appended."""
    policy = policy or {}
    verbs = set(policy.get("verbs") or READ_VERBS)
    if not isinstance(cmd, list) or not cmd:
        raise _err("KR2", "no verb given")
    verb = cmd[0]
    if not isinstance(verb, str) or verb.startswith("-"):
        raise _err("KR2", "the first item must be the verb, not a flag (%r)" % (str(verb)[:40],))
    if verb not in verbs:
        raise _err("KR2", "kubectl %s is not a read verb this action allows" % verb[:40])
    rest = list(cmd[1:])
    if verb == "auth":
        if not rest or rest[0] != "can-i":
            raise _err("KR2", "only 'auth can-i' is allowed")
        rest = rest[1:]
    pos, flags = split_args(rest, verb)
    deny = {r.lower() for r in policy.get("deny_resources", DEFAULTS["deny_resources"])}
    data = {r.lower() for r in policy.get("data_resources", DEFAULTS["data_resources"])}
    if verb in ("get", "describe"):
        for item, base in _kinds(pos):
            if "*" in item:
                raise _err("KR4", "wildcards are not allowed in %s" % verb)
            if base in deny:
                raise _err("KR4", "%s are never read through this action" % base)
            if base == "all":
                raise _err("KR4", "'all' is not allowed; name the resource types")
        if verb == "describe" and any(base in data for _, base in _kinds(pos)):
            raise _err("KR5", "describe prints the values of %s; list them with get instead" % "/".join(sorted(data)))
        if verb == "describe":
            allowed = {r.lower() for r in policy.get("describe_resources", DEFAULTS["describe_resources"])} - POD_KINDS
            # kubectl describe TYPE[,TYPE] NAME... or TYPE/NAME...: names after a bare type are not types
            # the whole type, not the part before the first dot: services.serving.knative.dev is not services
            kinds = [item.split("/", 1)[0] for item, _ in _kinds(pos if any("/" in p for p in pos) else pos[:1])]
            if not kinds:
                raise _err("KR10", "describe needs a resource type")
            for base in kinds:
                if base not in allowed:
                    raise _err("KR10", "describe %s prints text the gateway cannot filter (container env, annotations); "
                                       "use get -o json, which is filtered, or events" % base[:40])
    check_projection(flags, policy.get("projection_deny", ()))
    if verb in ("get", "describe") and any(base in data for _, base in _kinds(pos)):
        for v in _outputs(flags):
            if v.lower() not in DATA_FORMATS:
                raise _err("KR5", "-o %s would print the values of a data-carrying resource; use -o name or -o wide"
                           % v.partition("=")[0][:40])
    refused = {f.lower() for f in policy.get("refuse_formats", DEFAULTS["refuse_formats"])}
    for v in _outputs(flags):
        if v.partition("=")[0].lower() in refused:
            raise _err("KR9", "-o %s is refused by this action; use json (filtered structurally)" % v.partition("=")[0])
    check_projection_paths(flags)
    extra = _logs_caps(flags, policy) if verb == "logs" else []
    return list(cmd) + extra


def check_params(params, policy):
    """The action-level validator: KR1 on the target params, then check_command on the command param."""
    out = dict(params)
    cparam, nparam = policy.get("context_param", "context"), policy.get("namespace_param", "namespace")
    targets = policy.get("targets")
    if targets is not None:
        pair = {"context": out.get(cparam), "namespace": out.get(nparam)}
        if not any(t.get("context") == pair["context"] and t.get("namespace") == pair["namespace"] for t in targets):
            raise _err("KR1", "context %r with namespace %r is not an allowed target" % (pair["context"], pair["namespace"]))
    key = policy.get("command_param", "cmd")
    out[key] = check_command(out.get(key) or [], policy)
    return out


def validate_policy(policy, action):
    """Raise ValueError for a policy that is malformed or would widen the read set (used at catalogue load)."""
    if not isinstance(policy, dict):
        raise ValueError("kubectl policy must be an object")
    known = {"targets", "verbs", "deny_resources", "data_resources", "max_tail", "max_since", "refuse_formats",
             "projection_deny", "describe_resources", "command_param", "context_param", "namespace_param", "_comment"}
    extra = set(policy) - known
    if extra:
        raise ValueError("kubectl policy: unknown keys %s" % ", ".join(sorted(extra)))
    for v in policy.get("verbs") or []:
        if v not in READ_VERBS:
            raise ValueError("kubectl policy: %r is not a read verb (%s)" % (v, ", ".join(READ_VERBS)))
    describable = policy.get("describe_resources") or []
    if not isinstance(describable, list) or not all(isinstance(r, str) and r for r in describable):
        raise ValueError("kubectl policy: describe_resources must be a list of resource types")
    never = POD_KINDS | set(DEFAULTS["deny_resources"]) | set(DEFAULTS["data_resources"]) | {"all"}
    never |= {str(r).lower() for r in policy.get("deny_resources", []) + policy.get("data_resources", [])}
    for r in describable:
        if r.lower() in never or "*" in r or not re.fullmatch(r"[a-z0-9-]+", r.lower()):
            raise ValueError("kubectl policy: describe_resources cannot list %r (describe of pods, pod templates, "
                             "secrets and configmaps prints values the gateway cannot filter)" % r)
    if action.get("type") != "exec":
        raise ValueError("kubectl policy applies to exec actions only")
    params = action.get("params", {})
    key = policy.get("command_param", "cmd")
    if params.get(key, {}).get("type") != "list":
        raise ValueError("kubectl policy: %s must be a list param" % key)
    targets = policy.get("targets")
    if targets is not None:
        if not isinstance(targets, list) or not targets:
            raise ValueError("kubectl policy: targets must be a non-empty list")
        for t in targets:
            if not isinstance(t, dict) or set(t) != {"context", "namespace"}:
                raise ValueError("kubectl policy: each target is {context, namespace}")
        for p in (policy.get("context_param", "context"), policy.get("namespace_param", "namespace")):
            if p not in params:
                raise ValueError("kubectl policy: targets need the %s param" % p)
    argv = " ".join(action.get("argv", []))
    if "--request-timeout" not in argv:
        raise ValueError("kubectl policy: argv must fix --request-timeout")
    if "{cred:" not in argv or "--kubeconfig=" not in argv:
        raise ValueError("kubectl policy: argv must pass the gateway-held kubeconfig (--kubeconfig={cred:...})")
    parse_duration_s(str(policy.get("max_since", DEFAULTS["max_since"])))
    return True
