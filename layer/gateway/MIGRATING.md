# Migrating an agent's local guard scripts to gateway actions

Local guard scripts (a `bin/kube` that wraps kubectl, a `bin/sql` that checks queries, a `bin/act` that reads an
approval back) hold good policy logic in the wrong place: they run inside the agent container, next to the raw
credentials, so an agent that ignores the wrapper and calls the tool directly bypasses every rule. Moving them to
the gateway keeps the rules and moves the credentials out of the agent's reach.

## 1. Inventory

For each script, write down: the credential it reads (env var, file, kubeconfig), the upstream it calls, the verbs
or endpoints it allows, the rules it enforces (one line each, with their ids), and how it reports (exit codes,
audit file). Each verb becomes one gateway action; each rule maps to a field below.

| Local rule pattern | Gateway field |
|---|---|
| forced context / namespace / host | fixed elements of `argv` (exec) or the fixed `url` (http) |
| verb allowlist | a param with `pattern` (`get|describe|logs`), or one action per verb |
| refused flags in every spelling | list param `refuse_long`, `refuse_long_prefixes`, `refuse_short`, `value_short`, `allow_long` |
| a kubectl read-only guard (verbs, targets, secrets, projections, log caps) | action-level `"validate": {"kubectl": {...}}` (rules KR1-KR10) |
| one token per project / account | `credential.by_param` |
| an owner switch for a low-impact write that needs no approval | `approvals_required: 0` with `once_per`, `precheck`, `max_per_hour`, `enabled` |
| redact a body before posting it | param `"redact": true` |
| refused objects (secrets, "all") and value-projecting output templates | list param `deny_patterns` |
| log / output caps | `caps` (`--tail` max + default), `max_output`, `response.max_bytes` |
| output redaction / result scrubbing | `response.redact` (default on), `drop_fields`, `keep_fields` |
| SQL relation allowlist, single statement, no DML/DDL, macros | param `validate.sql` (`relations`, `macros`) |
| REST GET allowlist | one read action per endpoint, params regex-checked, `keep_fields` |
| prod switch in the agent's `.env` | `enabled` on the action (gateway config, not agent-writable) or no ACL entry |
| "metadata only, no business data" | `data_class` on each action, `clearance` per agent |
| approval readback with frozen command | `kind: "write"`: the gateway writes the ask and binds the params hash |
| single use (an actions.jsonl ledger) | the gateway's fsynced ledger (automatic for writes) |
| live-state check before acting | `precheck` (a read action + predicates) |
| one note per commit (a marker) | `once_per: "{project}:{mr}:{head_sha}"` |
| audit every call | automatic (`GATEWAY_AUDIT`, hash-chained, on the host) |
| exit codes 0 / 1 / 2 / 3 | `bin/gw` keeps the same contract |

## 2. Write the actions

Start from `actions.example.json` (Kubernetes read for one namespace, a Job delete with a precheck, a metadata SQL
query, GitLab MR read and one review note, a Jira read). Keep one action per distinct risk: a read-only kubeconfig
for reads, a separate, narrower credential for each write. Then:

```
gateway.py --check            # schema, catalogue rules, credential files present and mode 0600
```

Port the script's own tests: each refusal it tested becomes a `gw ...` call that must exit 2. The suites in
`test_gw_policy.py` and `test_gateway_v2.py` show the shape.

## 3. Move the credentials

Put each credential in the gateway (`gateway-secret put <ref>`), then **remove it from the agent**: its `.env`,
`.mcp.json`, mounted files (`~/.kube/config`) and the platform's credential store for that agent. Rotate it if it
was ever readable by the agent. Replace a person's token with a service identity scoped to what the actions need.

## 4. Point the scripts at the gateway

Either delete the wrapper and call `gw` from the skills, or keep the wrapper's interface and make it a thin shim:

```sh
#!/bin/sh
# bin/kube <verb> [args...]  ->  gateway action k8s.read (context and namespace chosen by the wrapper, checked by KR1)
cmd=$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "$@")
exec gw k8s.read --param context=example-context --param namespace=example-app --json-param cmd="$cmd"
```

Exit codes carry over: 0 ok, 1 upstream error, 2 refused (report it), 3 unreachable (report UNKNOWN, never green).
For writes, the skill calls `gw <action> --plan ...`, tells the person what is waiting, stops, and when woken by the
answer calls `gw <action> --plan-id <id> ...` with the same params. The agent no longer raises the ask itself.

## 5. Fence and verify

Apply the firewall so the agent bridge reaches only the gateway, the egress proxy and DNS. Then run
`tests/bypass/run-bypass.sh <agent> --write-action <name> --exec-action <name>` and keep its output: no credential
in the agent, direct calls fail, retargeting flags refused. Keep the old guard scripts' rule ids in the action
`describe`/`_comment` fields so reviewers can trace each rule to its new home.
