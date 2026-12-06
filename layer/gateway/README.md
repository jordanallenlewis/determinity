# gateway: the only holder of credentials for agents

## What it does

`gateway.py` is a small HTTP service (Python stdlib only) that agents call instead of calling a device, an account,
a database or a cluster directly. **The gateway holds every credential; an agent holds only its own gateway token.**
Together with the default-deny firewall (`../firewall`) and the hardened agent image (`../agent-image`), this means
a prompt-injected agent with code execution in its own container still cannot reach a system except through
allow-listed, audited, approval-gated named actions.

Each call is `POST /act/<action>` with `{"params": {...}}`. The gateway checks, in order:

1. **identity**: the agent's token (the tokens file holds sha256 hashes only), its container source address on the
   agent bridge, or both (`GATEWAY_IDENTITY`),
2. **ACL**: the agent may call this action (`acl.json`),
3. **data class**: the action's `data_class` is in the agent's clearance (default `metadata` and `internal`;
   `business` and `tenant` are refused unless granted explicitly),
4. the action is `enabled` (an environment switch the agent cannot flip: it lives in the gateway's root-owned config),
5. **params**: every param is allowed and matches its regex; list params of exec actions pass item, flag and deny
   rules; pluggable validators (the SQL policy) check the value,
6. for `kind: "write"`: **approval(s)** the gateway raised and a person answered (below),
7. **rate limits**: `max_per_hour` per action, `rate` per agent, `action_rate` per agent and action,
8. for writes with a `precheck`: the live state still matches, checked right before acting.

Then it runs the action (an HTTP call with the credential injected, or a CLI from an argv template with
gateway-held credential files, never a shell), passes the answer through the action's **response filter**, and
returns it. Every request and every decision goes to the hash-chained audit log (`lib/audit.py`). Refusals are
`{"error": "refused", "reason": "..."}` (400, 401, 403, 409, 413, 429, 502, 503); an outage of something the
gateway depends on is `{"error": "unavailable", ...}` (503, 504). `GET /healthz` answers without auth.

The thin client `bin/gw` turns this into exit codes for skills: 0 ok, 1 upstream error, 2 refused, 3 unreachable.

## Action types

### http (default)

```json
"jira.issue.read": {"kind": "read", "data_class": "internal", "method": "GET",
  "url": "https://jira.example.com/rest/api/3/issue/{key}?fields=summary,status",
  "credential": {"ref": "jira-basic", "prefix": "Basic "},
  "params": {"key": {"pattern": "[A-Z][A-Z0-9]{1,9}-[0-9]{1,7}"}},
  "response": {"drop_fields": ["fields.assignee.emailAddress"], "max_bytes": 524288}}
```

Params are percent-encoded into the URL. `body` is a fixed JSON template (a string that is exactly `"{param}"` becomes
the value); without it, a non-GET call sends the params not used in the URL as a JSON body. A `read` action must use
GET or name a `body` template (a SQL read is a POST with a fixed shape). `headers` adds fixed, non-secret headers.
Redirects are never followed.

### exec

```json
"k8s.read": {"kind": "read", "type": "exec",
  "argv": ["/usr/local/bin/kubectl", "--kubeconfig={cred:kubeconfig}", "--context=example-context",
           "--namespace=example-app", "--request-timeout=30s", "{verb}", "{args}"],
  "params": {"verb": {"pattern": "get|describe|logs|top|events"},
             "args": {"type": "list", "optional": true, "max_items": 16, "item_pattern": "...",
                      "refuse_long": ["--namespace", "--context", "--kubeconfig", "--token", "--as", "..."],
                      "refuse_long_prefixes": ["--as-", "--log"], "refuse_short": "nAsvkfw", "value_short": "olcL",
                      "deny_patterns": ["(?i)(^|,)secrets?(\\.[a-z0-9.]*)?($|,|/)", "..."]}},
  "caps": {"--tail": {"max": 2000, "default": 2000, "when": {"verb": "logs"}}},
  "env": {"HOME": "/tmp"}, "timeout": 45}
```

Rules X1-X6 (`gw_exec.py`): `argv[0]` is a fixed absolute path; no shell, no stdin, a fixed `PATH`, only the `env`
given, a private working directory and a timeout. `{param}` is replaced inside an element by an already-validated
scalar, which may not start with `-`. `{cred:name}` becomes the path of a gateway-held credential file;
`{credval:name}` (env only) its content. A `list` param (the agent sends a JSON array) must be a whole element; each
item must match `item_pattern` and no `deny_patterns`, and flags are refused in every spelling (`--flag`,
`--flag=v`, short clusters such as `-pn`, where a letter in `value_short` ends the cluster); a bare `--` is refused.
`caps` bound numeric flags. Output: `{"exit_code", "json" | "stdout", "stderr", "truncated"}`, 200 on exit 0, else 502.

### kubectl read-only policy (an action-level validator)

`"validate": {"kubectl": {"targets": [{"context": "example-context", "namespace": "example-app"}], "refuse_formats": ["yaml"]}}`
next to `params` (`gw_kubectl.py`, rules KR1-KR10). The action passes the whole kubectl command, verb first, as one
list param (`cmd`) and fixes `--kubeconfig={cred:...}`, `--context={context}`, `--namespace={namespace}` and
`--request-timeout` in `argv`. The gateway then refuses: a (context, namespace) pair not in `targets` (KR1); any
verb but get, describe, logs, top, events, explain, api-resources, version and `auth can-i`, so exec, cp,
port-forward, proxy, every write verb and every plugin name (KR2); retargeting, identity, impersonation and verbosity
flags in every spelling, including `--raw`, `--as`/`--as-group`, `--kubeconfig`/`--server`/`--token`/`--context`
and a value flag that would swallow one (KR3); secrets, `all` and wildcards in get/describe (KR4); describe of
configmaps and any output of them but a table, `-o wide` or `-o name` (KR5); follow and watch (KR6); logs past
`max_tail`/`max_since` (defaults appended) (KR7); any output format but name, wide, json and inline
`jsonpath=`, `jsonpath-as-json=` and `custom-columns=` (so no yaml, go-template, template, templatefile, `*-file`
or `--template`), `--allow-missing-template-keys`, inline projections that name env, data, args, annotations and
other value-carrying fields, recursive descent or member wildcards, and any projected or `--sort-by` path that
does not end on a scalar leaf from the gateway's list (`metadata.name`, `status.phase`, `spec.containers.image`, ...): a path that stops at an
object (`custom-columns=X:.spec`, `jsonpath={.items[0].spec}`, `{@}`) would print everything under it, env
included, in a form no redaction pattern matches, so read whole objects with `-o json`, which `drop_fields` and
redaction filter (KR8); formats in `refuse_formats` (KR9); describe of any kind not listed in the policy's
`describe_resources` (default: none; the whole type is compared, so `services.serving.knative.dev` is refused
when `services` is listed), and of pods and every kind with a pod template even when listed, because describe
prints container env and annotations as text (KR10). When kubectl exits non-zero the reply's `stderr` is a fixed
error, never kubectl's own: a projection that fails at run time (an index past the end, a missing key) makes
kubectl print the whole object it was given, annotations and env included. `--check` refuses a kubectl policy
that adds a verb, lacks `--request-timeout` or does not use a gateway-held kubeconfig. Keep the RBAC of that
kubeconfig read-only anyway: this policy narrows what the agent can ask, not what the credential can do.

## Response filters (every action)

`"response": {"redact": true, "drop_fields": [...], "keep_fields": [...], "max_bytes": N, "allow_binary": false}`
(`gw_filters.py`). Redaction is on by default: values of credential-named keys (password, secret, token, api_key,
authorization, cookie, private_key, ...), bearer/basic tokens, JWTs, PEM private keys, well-known token prefixes,
`password: x` pairs, `DB_PASSWORD: x` style keys and `{"name": "X_TOKEN", "value": ...}` environment pairs (JSON, YAML,
describe output), `user:pass@` in URLs, and **every credential the gateway holds for that action** (an upstream
that echoes the credential back) are masked as `[redacted]`. `drop_fields` removes dotted paths (`*` for any key;
lists walked implicitly); `keep_fields` keeps only the listed paths, a projection the gateway chooses. A JSON body over
`max_bytes` is refused; text is cut. A body that is not UTF-8 is refused (it cannot be redacted) unless
`allow_binary`.

## SQL policy (a pluggable param validator)

`"sql": {"pattern": "(?s).{1,20000}", "validate": {"sql": {"relations": ["sys.jobs", "information_schema.*"], "macros": true}}}`
(`gw_sql.py`, rules Q1-Q6): one statement; SELECT or WITH only; no DML/DDL/SET/CALL/EXPLAIN/TABLE() and other
forbidden keywords outside string literals; every FROM/JOIN/comma target is on the relation allowlist, a subquery
checked the same way, or a CTE name; quoting resolved before comparing; comments removed; a backslash inside a quoted
string refused (dialects disagree on it); optional `{{since:3h}}` macro expansion before the checks. Other
validators: put `<name>.py` with `check(value, policy)` in `GATEWAY_VALIDATORS` (root-owned) and name it in `validate`.

## Precheck (writes)

`"precheck": {"action": "<read action>", "params": {"name": "{name}"}, "predicates": [...]}` (`gw_predicates.py`).
The read runs as the gateway (no agent ACL needed, its own response filter applies) when the write is planned (no
ask is raised if it fails) and again right before the write. Predicates: `eq ne in not_in regex gt gte lt lte
contains exists absent older_than_s newer_than_s any_item` and `all`/`any`/`not`; a value `"{param}"` binds the
write's own param, so the check is about the object the person approved. A failure is 409 and does not spend the
approval.

A `precheck` may also be a list of such objects: every read runs and must pass, in order (e.g. the MR is still open at
that commit, and no note for that commit exists yet).

## Bounded writes (no person in the loop)

`"approvals_required": 0` makes a write that runs without an approval, for low-impact writes an owner has decided to
allow (one review note per commit). It must have `once_per`, `precheck` and `max_per_hour`; the kill switch, the
ledger and the audit record ("approved" before the write) still apply, `POST /plan` raises nothing, and `--check`
warns about every such action. Switch it on and off with `enabled`.

## Approvals for writes

1. `POST /plan/<action>` validates as above, runs the precheck, then **the gateway raises the approval ask itself**
   (options `Approve` / `Deny`) as that agent. The title comes from `describe`, the question lists the agent,
   the action, `effect` and every param as `key = "value"` (secret params as `(secret, not shown)`). With
   `approvals_required: 2` (or 3) it raises one ask per approval.
2. It records, in its own plans file (mode 0600): plan id (also the ask's `request_id`), agent, action, sha256 of the
   canonical action + params, the queue item id(s) and the exact text sent.
3. A person answers in Trinity.
4. `POST /act/<action>` with the same params and `plan_id`. The gateway re-reads every item and requires: same
   agent, item id and `request_id`; `type` approval; title, question and options unchanged; status
   `responded`/`acknowledged`; the response **exactly** `Approve` (`GATEWAY_APPROVE_OPTION`); `expires_at` not passed;
   an answerer recorded (`responded_by_id`/`responded_by_email`) who is **not the gateway's own Trinity account**
   (`GATEWAY_SELF_PRINCIPALS`) and **not the requesting agent** (its name or any `trinity_principals` in its ACL
   entry); for several approvals, **distinct answerers**.
5. The plan id, every item id and the `once_per` key are written to the ledger (fsynced) before the upstream call:
   one approval buys one call, even if the call fails. `once_per` (e.g. `"{project}:{mr}:{head_sha}"`) also refuses a
   second write for the same object version under a new approval (one review note per commit).

Why the answerer check matters: the gateway raises asks with an admin's user-scoped Trinity key, which could also
answer them. Trinity shows such a key the answerer of a row; the gateway refuses any answer that came from that
account. Use a dedicated Trinity user for the gateway and list its id and email in `GATEWAY_SELF_PRINCIPALS`
(`--check` warns when it is empty). With `GATEWAY_REQUIRE_ANSWERER=1` (default) an answer with no recorded
answerer is refused.

## Credentials by param, redacted params

`"credential": {"by_param": {"param": "project", "refs": {"101": "gitlab-a", "102": "gitlab-b"}}, "header": "PRIVATE-TOKEN", "prefix": ""}`
picks the credential file from a fixed map by the validated value of one param (one token per project); a value with
no entry is refused (403) unless a fallback `ref` is given. Every mapped credential is masked in answers. A string
param with `"redact": true` is passed through the redaction rules before it is used (a note body the gateway posts).

## Data classes, identity, rate limits

`acl.json` (v2; the legacy `{"agent": ["action", ...]}` form still loads, with default clearance):

```json
{"agents": {"ops-agent": {"actions": ["k8s.read", "gitlab.mr.note"], "clearance": ["metadata", "internal"],
                          "sources": ["172.28.0.10"], "trinity_principals": ["agents-service-user"],
                          "rate": {"per_minute": 60}, "action_rate": {"gitlab.mr.note": {"per_hour": 5}}}}}
```

Actions carry `data_class` (`metadata`, `internal` (default), `business`, `tenant`). `GATEWAY_IDENTITY`: `token`
(default), `source_ip` (the container address on the agent bridge, from `sources`), or `token+source_ip` (both must
agree: a stolen token is useless from another container). Docker can reassign bridge addresses when containers are
re-created: pin them, or keep `token`.

## Run it as a container (recommended)

No root systemd unit on the host: a docker-group user runs it.

```
docker build -f layer/gateway/Dockerfile -t determinity-gateway:local .        # from the repository root
mkdir -p layer/gateway/etc && cp layer/gateway/{actions,acl}.example.json layer/gateway/etc/   # then edit
mv layer/gateway/etc/actions.example.json layer/gateway/etc/actions.json; mv layer/gateway/etc/acl.example.json layer/gateway/etc/acl.json
T=$(openssl rand -hex 32); printf '%s  ops-agent\n' "$(printf %s "$T" | sha256sum | cut -d' ' -f1)" > layer/gateway/etc/tokens
layer/gateway/gateway-secret put kubeconfig < ./kubeconfig-readonly     # each credential, from stdin
layer/gateway/gateway-secret put trinity-token                           # the gateway's dedicated Trinity user key
docker run --rm -v "$PWD/layer/gateway/etc:/etc/determinity/gateway:ro" -v determinity-gateway-creds:/run/determinity-creds:ro \
  -e GATEWAY_SELF_PRINCIPALS=<id>,<email> determinity-gateway:local --check
GATEWAY_SELF_PRINCIPALS=<id>,<email> docker compose -f layer/gateway/docker-compose.gateway.yml up -d
```

The image runs as uid 10001 with a read-only root filesystem, `cap_drop: ALL` and `no-new-privileges`. Credentials
live in the `determinity-gateway-creds` volume (under `/var/lib/docker/volumes`, root-only on the host), owned by
uid 10001, mode 0600, mounted read-only; agents never mount it. `GATEWAY_STRICT_CREDS=1` (the image default) refuses
a credential file readable by group or others. State (plans, ledger, audit log, kill switch) is in
`determinity-gateway-state`. The gateway joins the agent bridge at a fixed address and a separate upstream network for
its own egress. Give agents `GATEWAY_URL=http://172.28.255.250:8780` (or `http://determinity-gateway:8780`) and their
token, and install `bin/gw` in the agent image. Then fence the agents (`../firewall`): the agent bridge reaches only
the gateway, the egress proxy and DNS. `gateway.service` remains for hosts where a root systemd unit is fine.

`--check` validates `actions.json` and `acl.json` against `actions.schema.json` / `acl.schema.json` (a stdlib JSON
Schema subset, `gw_schema.py`), loads them, and checks every referenced credential file exists with mode 0600 or
stricter. Exit 0 clean, 1 on errors. Run it in CI on the config repository.

## Client: bin/gw

```
gw k8s.read --param verb=get --json-param 'args=["pods","-o","wide"]'
gw sql.metadata.query --param sql="SELECT job_id FROM sys.jobs_recent WHERE submitted_epoch_millis > {{since:3h}}"
gw gitlab.mr.note --plan --param project=101 --param mr=7 --param head_sha=<sha> --param note="..."
gw gitlab.mr.note --plan-id gwp-... --param project=101 --param mr=7 --param head_sha=<sha> --param note="..."
```

Prints JSON. Exit 0 ok, 1 upstream error, 2 refused (report it, never work around it), 3 unreachable (report
UNKNOWN). Token from `GATEWAY_TOKEN` or `GATEWAY_TOKEN_FILE`. See `MIGRATING.md` for moving local guard scripts.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `GATEWAY_BIND` / `GATEWAY_PORT` | `127.0.0.1` / `8780` (image: `0.0.0.0`) | listen address |
| `GATEWAY_TOKENS` / `GATEWAY_ACTIONS` / `GATEWAY_ACL` | `/etc/determinity/gateway/{tokens,actions.json,acl.json}` | config |
| `GATEWAY_CREDS` | `$CREDENTIALS_DIRECTORY`, else `/etc/determinity/gateway/creds` (image: `/run/determinity-creds`) | credential files |
| `GATEWAY_STRICT_CREDS` | `1` | refuse credential files readable by group/others |
| `GATEWAY_IDENTITY` | `token` | `token`, `source_ip`, `token+source_ip` |
| `GATEWAY_SELF_PRINCIPALS` | empty | the gateway's own Trinity user id(s)/email(s): answers from them are refused |
| `GATEWAY_REQUIRE_ANSWERER` | `1` | refuse approvals without a recorded answerer |
| `GATEWAY_APPROVE_OPTION` | `Approve` | the exact approving option |
| `GATEWAY_VALIDATORS` | unset | directory of extra param validators |
| `GATEWAY_LEDGER` / `GATEWAY_PLANS` | `/var/lib/determinity/gateway/{used,plans}.json` | single-use ledger / plans |
| `GATEWAY_PLAN_TTL` / `GATEWAY_PLAN_MAX_PER_HOUR` | `86400` / `20` | plan lifetime; plans per agent per hour |
| `GATEWAY_DISABLE` | `/etc/determinity/gateway.disable` | kill switch file: refuses writes |
| `GATEWAY_AUDIT` | `/var/lib/determinity/gateway/audit.jsonl` | hash-chained audit log; `off` disables (`--check` warns) |
| `GATEWAY_MAX_REQUEST` / `GATEWAY_MAX_RESPONSE` | 65536 / 1048576 | size caps |
| `GATEWAY_TIMEOUT` | `20` | upstream timeout, seconds |
| `TRINITY_URL` / `TRINITY_TOKEN_FILE` | `http://127.0.0.1:8000` / `/etc/determinity/gateway/trinity-token` | Trinity |
| `DETERMINITY_LIB` | `/usr/local/lib/determinity` | where `audit.py` is found |

Action fields (all validated by `actions.schema.json`): `kind`, `type`, `enabled`, `data_class`, `describe`,
`effect`, `sensitive`, `max_per_hour`, `approvals_required`, `once_per`, `precheck`, `response`, `params`
(`pattern`, `optional`, `secret`, `redact`, `type`, `validate`, list rules), action-level `validate` (`kubectl`); http: `method`, `url`, `headers`, `body`,
`credential` (`ref`, `by_param`, `header`, `prefix`); exec: `argv`, `env`, `timeout`, `max_output`, `caps`.

## Limits

- The gateway trusts Trinity's record of who answered. A Trinity administrator can still answer as themselves, which
  is the intended path; an administrator who acts maliciously is out of scope (see `docs/threat-model.md`).
- The Trinity key the gateway holds can still answer asks in Trinity itself; the answerer check makes those answers
  useless to the gateway, but keep the key in the credential volume and use a dedicated user.
- A precheck and the write are two calls: the state can change between them (time of check to time of use). Keep
  write actions narrow and their effect idempotent where possible.
- Redaction is pattern-based. Prefer `keep_fields` projections and narrow actions to relying on masking.
- The SQL policy is a conservative tokenizer, not a full parser for every dialect; it refuses what it cannot
  classify. Keep the database credential itself least-privileged.
- Exec actions are only as narrow as the CLI and the credential behind them: give the gateway a read-only service
  account for read actions and a separate, narrower one for each write action.

## Undo

- Stop writes only: `touch /etc/determinity/gateway.disable` on the host (the compose file mounts that directory read-only
  as the kill-switch location, so `determinity-panic` works unchanged); remove the file to resume.
- Stop everything: `docker compose -f layer/gateway/docker-compose.gateway.yml down` (or `systemctl disable --now determinity-gateway`).
- Remove: also `docker volume rm determinity-gateway-creds determinity-gateway-state` (this deletes the ledger and audit log: ship them first).
- Rotate a leaked credential: `gateway-secret put <ref>` and restart; agents never held it.
- Revoke an agent: delete its line from `tokens` (and its ACL entry) and restart.
