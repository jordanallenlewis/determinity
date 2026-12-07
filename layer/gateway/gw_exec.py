"""Exec actions: run one CLI server-side from an argv template, never through a shell. Pure helpers plus run().

An exec action:

  "type": "exec",
  "argv": ["/usr/local/bin/kubectl", "--kubeconfig={cred:kubeconfig}", "--context=ctx", "--namespace=ns",
           "{verb}", "{args}"],
  "params": {"verb": {"pattern": "get|describe|logs|top|events"},
             "args": {"type": "list", "max_items": 16, "item_pattern": "...", "refuse_long": ["--namespace", ...],
                      "refuse_short": "nAsvkfw", "value_short": "olcL", "deny_patterns": ["(?i)^secrets?$"]}},
  "env": {"HOME": "/tmp", "KUBECACHEDIR": "/tmp/kube-cache"},
  "timeout": 30, "max_output": 1048576,
  "caps": {"--tail": {"max": 2000, "default": 2000, "when": {"verb": "logs"}}}

Rules (each has a test in test_gw_policy.py):
  X1  argv[0] is an absolute path; the process gets no shell, no stdin, a fixed PATH and only the "env" given
      (never the gateway's own environment), a private working directory and a timeout.
  X2  "{param}" inside an argv element is replaced by that scalar param's value (already regex-checked). A scalar
      value may not start with "-" (it would become a flag) unless its spec says "allow_dash": true.
  X3  "{cred:name}" is replaced by the path of the gateway-held credential file "name"; "{credval:name}" (env only)
      by its content. The agent never sees either.
  X4  a "list" param must be a whole argv element; it expands into one element per item. Each item must match
      "item_pattern", must not match any "deny_patterns", and flags are refused in every spelling: --flag,
      --flag=value, and short clusters (-pn), where a letter in "value_short" ends the cluster (the rest is its
      value). "allow_long" (optional) is the only set of long flags accepted. A bare "--" is refused.
  X5  "caps": a numeric flag may not exceed "max" in either spelling (--tail=N or --tail N); "default" is appended
      when the flag is absent; "when" limits the cap to calls whose params equal the given values.
  X6  output: stdout and stderr each read up to "max_output" bytes (the rest is dropped and "truncated" set),
      then passed through the action's response filter (redaction) before the agent sees them.
"""
import os
import re
import subprocess
import tempfile

PATH = "/usr/local/bin:/usr/bin:/bin"
TEMPLATE_RE = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
CRED_RE = re.compile(r"\{cred:([A-Za-z0-9][A-Za-z0-9._-]{0,63})\}")
CREDVAL_RE = re.compile(r"\{credval:([A-Za-z0-9][A-Za-z0-9._-]{0,63})\}")


class ExecPolicyError(ValueError):
    pass


def flag_name(tok):
    return tok.split("=", 1)[0].lower()


def check_list(name, items, spec):
    """X4 for one list param. Returns the list of strings."""
    if not isinstance(items, list):
        raise ExecPolicyError("param %r must be a JSON array of strings" % name)
    if len(items) > int(spec.get("max_items", 32)):
        raise ExecPolicyError("param %r has more than %d items" % (name, int(spec.get("max_items", 32))))
    item_re = spec.get("item_pattern", r"[A-Za-z0-9._:/=,@+-]{1,256}")
    refuse_long = {f.lower() for f in spec.get("refuse_long", [])}
    refuse_prefix = [p.lower() for p in spec.get("refuse_long_prefixes", [])]
    allow_long = {f.lower() for f in spec["allow_long"]} if "allow_long" in spec else None
    refuse_short = set(spec.get("refuse_short", ""))
    value_short = set(spec.get("value_short", ""))
    deny = [re.compile(p) for p in spec.get("deny_patterns", [])]
    out = []
    for it in items:
        if isinstance(it, bool) or not isinstance(it, (str, int)):
            raise ExecPolicyError("param %r: every item must be a string" % name)
        it = str(it)
        if not re.fullmatch(item_re, it):
            raise ExecPolicyError("param %r: item %r does not match its pattern" % (name, it[:80]))
        for rx in deny:
            if rx.search(it):
                raise ExecPolicyError("param %r: item %r is refused by this action's policy" % (name, it[:80]))
        if it == "--":
            raise ExecPolicyError("param %r: a bare -- is not allowed" % name)
        if it.startswith("--"):
            fl = flag_name(it)
            if fl in refuse_long or any(fl.startswith(p) for p in refuse_prefix):
                raise ExecPolicyError("param %r: %s is not allowed; the gateway fixes it" % (name, fl))
            if allow_long is not None and fl not in allow_long:
                raise ExecPolicyError("param %r: %s is not on this action's flag allowlist" % (name, fl))
        elif it.startswith("-") and len(it) > 1 and not re.fullmatch(r"-\d+(\.\d+)?", it):
            for ch in it[1:]:
                if ch in refuse_short:
                    raise ExecPolicyError("param %r: -%s is not allowed; the gateway fixes it" % (name, ch))
                if ch in value_short:
                    break
                if ch == "=":
                    raise ExecPolicyError("param %r: malformed flag %r" % (name, it[:80]))
        out.append(it)
    return out


def apply_caps(args, caps, params):
    """X5 over the expanded argument list (flags may arrive inside a list param)."""
    args = list(args)
    for flag, cap in (caps or {}).items():
        when = cap.get("when") or {}
        if any(str(params.get(k)) != str(v) for k, v in when.items()):
            continue
        seen = False
        for i, a in enumerate(args):
            val = None
            if a.lower() == flag.lower():
                if i + 1 >= len(args):
                    raise ExecPolicyError("%s needs a value" % flag)
                val = args[i + 1]
            elif a.lower().startswith(flag.lower() + "="):
                val = a.split("=", 1)[1]
            if val is None:
                continue
            seen = True
            if not re.fullmatch(r"\d{1,9}", val) or int(val) > int(cap["max"]):
                raise ExecPolicyError("%s must be a whole number no larger than %d" % (flag, int(cap["max"])))
        if not seen and cap.get("default") is not None:
            args.append("%s=%s" % (flag, cap["default"]))
    return args


def build_argv(action, params, cred_path):
    """The argv to run. params: validated scalars (str) and lists. cred_path(name) -> absolute path."""
    spec = action.get("params", {})
    out = []
    expanded = []
    for el in action["argv"]:
        whole = TEMPLATE_RE.fullmatch(el)
        if whole and spec.get(whole.group(1), {}).get("type") == "list":
            vals = params.get(whole.group(1), [])
            out.extend(vals)
            expanded.extend(vals)
            continue

        def sub(m):
            p = m.group(1)
            if spec.get(p, {}).get("type") == "list":
                raise ExecPolicyError("list param %s must be a whole argv element" % p)
            v = params.get(p, "")
            if v.startswith("-") and not spec.get(p, {}).get("allow_dash"):
                raise ExecPolicyError("param %r may not start with '-'" % p)
            return v
        el = CRED_RE.sub(lambda m: cred_path(m.group(1)), el)
        el = TEMPLATE_RE.sub(sub, el)
        if whole and el == "":
            continue  # an optional scalar param left out
        out.append(el)
    tail = apply_caps(expanded, action.get("caps"), params)
    out.extend(tail[len(expanded):])
    return out


def build_env(action, cred_path, cred_value):
    env = {"PATH": PATH, "LANG": "C.UTF-8", "HOME": "/tmp"}
    for k, v in (action.get("env") or {}).items():
        v = CRED_RE.sub(lambda m: cred_path(m.group(1)), str(v))
        v = CREDVAL_RE.sub(lambda m: cred_value(m.group(1)), v)
        env[k] = v
    return env


def run(argv, env, timeout, max_output):
    """X1/X6. Returns (exit_code, stdout_bytes, stderr_bytes, truncated). Raises subprocess.TimeoutExpired,
    OSError (cannot start)."""
    with tempfile.TemporaryDirectory(prefix="gw-exec-") as cwd, \
            tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err, env=env, cwd=cwd,
                              timeout=timeout, close_fds=True, shell=False)
        out.seek(0)
        err.seek(0)
        so, se = out.read(max_output + 1), err.read(max_output + 1)
    truncated = len(so) > max_output or len(se) > max_output
    return proc.returncode, so[:max_output], se[:max_output], truncated
