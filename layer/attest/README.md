# attest: prove the controls hold on the running install

## What it does

`bin/determinity-attest` checks, against a running Trinity with Determinity beside it, that each control in
`docs/control-matrix.md` actually holds, and records every run so the record cannot be quietly edited. It is the
evidence an auditor asks for ("show me it is in force today"), not a unit test of the logic.

Each probe has a stable id, maps to one control (`Cxx`) and ends **pass**, **fail**, **gap** or **skip** with a
reason. `determinity-attest --list-probes` prints them:

| Control | Probe | Where it runs | What must hold |
|---|---|---|---|
| C1 | `agent.uid` | each agent | the agent user is not uid 0 |
| C1 | `agent.sudo` | each agent | `sudo -n true` fails |
| C1 | `agent.setuid` | each agent | no setuid/setgid file (`find / -xdev`) |
| C2 | `agent.selftest` | each agent | `/usr/local/bin/determinity-selftest` exists and passes |
| C3 | `agent.credentials` | each agent | no token-shaped values, kubeconfigs, credential files, or secret-named variables in the env and `.env` files |
| C3 | `agent.gateway` | each agent | the gateway answers `/healthz` and refuses `POST /act/...` without a token (401) |
| C24 | `agent.model-routing` | each agent | the managed routing files are root-owned, have no write bit, the agent cannot write them or their directory, and they set the expected values |
| C24 | `agent.model-gateway-token` | each agent | the model gateway refuses a request without a token (401) |
| C26 | `agent.model-gateway-model` | each agent | with the agent's own token (opt-in), an unknown model is refused (400/403) |
| C5 | `agent.egress-direct` | each agent | a direct connection to an off-list host fails |
| C6 | `agent.egress-proxy` | each agent | the same host is refused through the proxy; with no proxy configured anywhere the evidence says so and the request is made directly |
| C6 | `agent.egress-allowed` | each agent | an allowlisted URL works through the proxy (or, with no proxy configured, directly, and the evidence says so) |
| C7 | `agent.private-blocked` | each agent | private ranges and cloud metadata are unreachable (TCP) |
| C7 | `agent.private-allowed` | each agent | the `ALLOW_TCP` pairs you list are reachable |
| C11 | `platform.agents` | host | at least `agents.min_count` agent containers run |
| C15 | `platform.sso-forged-headers` | host | forged identity headers (`Remote-User`, `X-Forwarded-User`, `X-Auth-Request-Email`, ...) to the public listener get a redirect or 401/403, never a 200, and the forged identity is not echoed |
| C8 | `platform.trinity-audit-chain` | host | Trinity's audit hash chain is enabled and the newest `window` rows verify (`GET /api/audit-log?limit=1`, `POST /api/audit-log/verify`, admin key) |
| C8 | `platform.determinity-audit` | host | each Determinity audit log verifies (`lib/audit.py`, as `determinity-audit-verify`); files on the host or read with `docker exec <container> cat` |
| C27 | `platform.backups` | host | the newest file in `backups.dir` matching `pattern` is younger than `max_age_hours` |
| C10 | `platform.panic` | host | `determinity-panic` is present and executable; optionally a `--dry-run` |

## Why

`determinity-addon-check --live` alerts when a control drops. An attestation answers a different question: which
controls are in force on this install today, with what evidence, recorded so that it can be shown later. It is
meant to run on a partially hardened install too: a piece that is not deployed yet is a **gap** (declared in
`not_installed`, below) or a configured **skip** with your reason, never a silent pass.

### Gap: not installed on this host

A **fail** means a control that is installed does not hold. A **gap** means the operator declared the control's
component not installed on this host (`not_installed`), and its probe failed. Both count against the result: a
run with a gap is `FAIL` and exits 1, so a host with missing controls never attests as passing. Gaps are counted
apart (`N pass, N fail, N gap, N skip`) and summarised once per component with the reason, what installing it
needs, and whether that needs root (`determinity-attest --list-components`):

| Component | Probes that can become gaps | Root to install |
|---|---|---|
| `gateway` | `agent.gateway` | no (a container on the agent bridge address) |
| `model-gateway` | `agent.model-routing`, `agent.model-gateway-token`, `agent.model-gateway-model` | no (a container, and the agent image built with `MODEL_GATEWAY_URL`) |
| `egress-proxy` | `agent.egress-proxy`, `agent.egress-allowed` | no (a container; it only binds once direct egress is blocked) |
| `firewall` | `agent.egress-direct`, `agent.private-blocked`, `agent.private-allowed` | yes (nftables / iptables on the host) |

A probe of a not-installed component that holds anyway still passes, a skip stays a skip, and no other probe can
become a gap: the agent-side controls (uid, sudo, setuid, self-test, credentials) are always pass or fail.

## Safety rules

- **Read-only.** Agent probes run with `docker exec -u developer` (configurable). The commands are `id`, `sudo -n
  true`, `find`, `determinity-selftest`, `curl` with `-o /dev/null`, a TCP connect through bash's `/dev/tcp`
  under `timeout`, and two short Python readers sent on stdin (`python3 -I -S -`). Nothing is written in a
  container. The gateway probes post to a probe action name and an unknown model, which are refused before any
  upstream call.
- **No secret values.** The credential scanner runs inside the container and sends back only paths, finding kinds
  and variable names. Every evidence string is masked again on the host for token shapes (GitHub, GitLab, AWS key
  ids, Slack, Anthropic and other `sk-` keys, Google API keys, JWTs, private-key blocks, credentials in URLs) before
  it reaches the table, the reports or the chat message. The Trinity admin key and the webhook URL are read from
  files and never printed.
- **Short timeouts.** Every network probe has its own timeout (`curl -m`, `timeout`) plus a hard limit on the
  `docker exec`. A timeout on a "must be refused" probe counts as dropped only where a drop looks like a timeout
  (the TCP probe); a `docker exec` that times out is a failure.
- **Fail closed.** Docker unreachable, curl missing, a crashed probe: fail, never pass.
- **Trust.** Agent probes use the container's own tools, so they are evidence of how the image and network are
  configured, not proof against an attacker already inside that container. The network probes (`egress-*`,
  `private-*`) are also evidence for the firewall and proxy, which the agent cannot change.

## Run it

On a Trinity VM with Determinity checked out in `~/determinity` (a docker-group user is enough; no root):

```
mkdir -p ~/.config/determinity
cp ~/determinity/layer/attest/config.example.json ~/.config/determinity/attest.json    # edit it
~/determinity/bin/determinity-attest --check-config --config ~/.config/determinity/attest.json
~/determinity/bin/determinity-attest --config ~/.config/determinity/attest.json --markdown
```

Output: a table on stdout, a JSON report (and with `--markdown` a Markdown report) in `report_dir`
(default `~/.local/state/determinity/attest/attest-<UTC time>.json`), and one event appended to
`<report_dir>/attest-audit.jsonl`:

```
CTRL PROBE                        TARGET    STATUS EVIDENCE
C1   agent.uid                    agent-ops PASS   uid 1000
C3   agent.credentials            agent-ops FAIL   2 credential finding(s): /home/developer/workspace/.env: GITHUB_TOKEN (dotenv_name); ...
C24  agent.model-routing          agent-ops FAIL   61-model-gateway.json missing; ...
...
NOT INSTALLED: firewall (agent bridge firewall (layer/firewall); C5, C7; 2 probe result(s)): no root on this host. Installing it needs root: ...
result: FAIL (21 pass, 6 fail, 2 gap, 7 skip) on trinity-vm-1 at 2026-12-05T16:00:00Z
report: /home/me/.local/state/determinity/attest/attest-20261205T160000Z.json sha256 3f4b...; audit event b9ca7099...
```

Options: `--agent NAME` (repeatable) limits the agents, `--skip PROBE` skips one for this run, `--report FILE`,
`--markdown [FILE]`, `--audit-log FILE`, `--json` (print the report), `--quiet` (failing and gap rows only),
`--notify-cmd CMD`, `--list-components`.

Exit codes: 0 every probe passed or was skipped; 1 any probe failed or is a gap, or the report or the audit event
could not be written; 2 usage or config error.

### The record

The audit event (`lib/audit.py`, component `attest`) has `decision` pass or fail, `params_sha256` set to the sha256
of the exact report file, and `detail` with the report sha256, the pass/fail/gap/skip counts, the number of agents
and the host. Ship `attest-audit.jsonl` with the other audit files (`../audit`), so a cut tail shows against the off-host copy.
To check a report later:

```
determinity-attest --verify-report attest-20261205T160000Z.json --audit-log attest-audit.jsonl
determinity-audit-verify attest-audit.jsonl
```

An edited report no longer matches any recorded sha256; an edited, removed or reordered event breaks the chain.

### Notify on failure

`--notify-cmd CMD` runs `CMD` (split like a shell would, run without one) only on a failing run, with a short
summary on stdin: the counts, one line per failing probe, the report path and its sha256. `notify-webhook` posts
stdin to a Google Chat or Slack incoming webhook whose URL it reads from a 0600 file:

```
printf '%s\n' 'https://chat.googleapis.com/v1/spaces/.../messages?key=...&token=...' > ~/.config/determinity/webhook-url
chmod 600 ~/.config/determinity/webhook-url
determinity-attest --config ~/.config/determinity/attest.json \
  --notify-cmd "$HOME/determinity/layer/attest/notify-webhook --url-file $HOME/.config/determinity/webhook-url"
```

### Schedule

No root and no systemd for your user: `attest.cron.example` is one crontab line (hourly, `--quiet`, notify on
failure). With root and systemd: `determinity-attest.service` and `.timer` (the installer puts the script in
`/usr/local/sbin` and the example config in `/etc/determinity/attest/config.json`).

## Configuration

`config.example.json` (schema `config.schema.json`; the script validates the same rules). Every key is optional;
the defaults are the reference layout in the other READMEs (gateway `http://172.28.0.1:8780`, model gateway
`http://172.28.255.251:8791`, proxy from the agent's `HTTPS_PROXY`). Unknown keys are refused; keys starting with `_`
are comments.

| Key | Default | Meaning |
|---|---|---|
| `skip` | `{}` | probe id -> reason. The row shows the reason. Use it for a probe that does not apply, never to hide a failure |
| `not_installed` | `{}` | component -> why it is not installed on this host (`gateway`, `model-gateway`, `egress-proxy`, `firewall`). Its failing probes become gaps (above): still failing the run, listed apart with what installing needs |
| `host_label` | hostname | name in the reports |
| `report_dir`, `audit_log`, `keep_reports` | `~/.local/state/determinity/attest`, `<report_dir>/attest-audit.jsonl`, 200 | where reports and the record go; older reports are pruned, the audit log never is |
| `versions.trinity` / `versions.trinity_dir` | "" | Trinity version in the report, or read `TRINITY_IMAGE_TAG` (only that line) from `<trinity_dir>/.env` |
| `agents.label`, `agents.name_prefix` | `trinity.platform=agent`, `agent-` | a container is an agent if it has the label or the prefix |
| `agents.exclude`, `agents.user`, `agents.python` | `[]`, `developer`, `python3` | name globs to leave out; `docker exec -u`; python in the image |
| `agents.min_count`, `agents.exec_timeout` | 1, 30 | fewer running agents fails `platform.agents`; seconds added to each probe's own timeout |
| `credentials.paths` | `["/home/developer"]` | scanned inside each agent (the agent volume) |
| `credentials.allow_names` | `GATEWAY_TOKEN`, `TRINITY_MCP_API_KEY`, `TRINITY_*_TOKEN` | expected variable / `.env` names (globs) |
| `credentials.by_design` | `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY` | variable name glob -> why the platform puts it in every agent (Trinity injects its model credential). Such a variable is still a finding and still fails C3; it is reported with `category: platform` and the reason, and counted apart in the evidence ("N injected by the platform by design, M other"). Only the model gateway (C24) removes it |
| `credentials.allow_paths` | `[]` | expected file paths (globs). If an agent carries its model-gateway token in `AWS_BEARER_TOKEN_BEDROCK`, add that name to `allow_names` (it is a gateway token, not an AWS credential) |
| `credentials.skip_dirs`, `max_files`, `max_file_bytes`, `timeout` | `node_modules`, caches, ...; 20000; 1 MiB; 120 | scan limits; a partial scan says so |
| `gateway.url` | `http://172.28.0.1:8780` | as agents see it; "" skips `agent.gateway` |
| `model_routing.files` | `60-routing-env.json`, `61-model-gateway.json` | managed settings files under `/etc/claude-code/managed-settings.d/` |
| `model_routing.expect` | `ANTHROPIC_BEDROCK_BASE_URL`, `CLAUDE_CODE_USE_BEDROCK=1` | env values the managed files must set (add `HTTPS_PROXY`) |
| `model_gateway.url`, `use_agent_token` | `http://172.28.255.251:8791`, false | "" skips both model probes; `use_agent_token` lets `agent.model-gateway-model` send the agent's own `ANTHROPIC_CUSTOM_HEADERS` / `AWS_BEARER_TOKEN_BEDROCK` from inside its container |
| `egress.blocked_url` | `https://example.net/` | an https URL that must NOT be reachable (https so a proxy refusal is a curl error, not the proxy's own 403 page) |
| `egress.allowed_url`, `egress.proxy_url` | "", "" | an allowlisted URL (empty skips); a proxy to use instead of the agent's `HTTPS_PROXY` |
| `firewall.blocked`, `firewall.allowed` | metadata, 10.0.0.1:22, 192.168.0.1:443; `[]` | `host:port` that must fail / succeed by TCP |
| `sso.url`, `expect_status`, `insecure` | "", 30x/401/403, false | the public listener; "" skips |
| `trinity_audit.url`, `token_file`, `window` | "", "", 1000 | Trinity backend and a file with an admin API key; "" skips |
| `determinity_audit.files` | `[]` | paths, or `{"container", "path"}` for a log inside a container volume (a docker-group user cannot read `/var/lib/docker/volumes`) |
| `backups.dir`, `pattern`, `max_age_hours` | "", `*`, 26 | "" skips |
| `panic.path`, `dry_run` | next to the script, false | `dry_run` also runs `determinity-panic --dry-run --json --no-trinity --no-firewall` (writes nothing) |

## Limits

- Probes see the install from one agent's position at one moment. A pass is evidence for that moment; schedule it.
- A refused TCP connection and a dropped one both count as blocked for `agent.private-blocked`; pick targets that
  would answer if the firewall let them through (a real host on the LAN, the metadata address).
- One credential is one finding: a variable (env or `.env`) or, for what is not tied to a name, a file. The
  finding's `kinds` lists every classifier that matched it (for example `env_name`, `anthropic_key`,
  `openai_style_key` for one `sk-ant-` token), so the count is the number of credentials, not of pattern hits.
- The credential scanner recognises shapes and names. A secret with neither (a random string in a file called
  `notes`) is not found; keep the names in `allow_names` short so a real finding stands out.
- `agent.model-routing` checks the files Claude Code reads as managed settings. It cannot see per-process env
  overrides, which managed policy env beats anyway (see `../agent-image`).
- Trinity's verify endpoint checks only rows written after the hash chain was enabled; earlier rows are counted as
  unhashed (`verified_partial`).

## Tests

`python3 -m unittest test_attest` from `tests/` (part of `ci/run-tests.sh`): a fake docker runner injected in
place of subprocess, a fake HTTP client, and the real in-container scanner run locally against a temp home with
planted fake tokens. Covers pass, fail, gap and skip per probe, gaps never hiding a failure, the no-proxy egress
evidence, one finding per credential with its classifiers and categories, discovery, read-only commands, secret redaction in the
table, JSON, Markdown and notify output, timeouts, the audit event and `--verify-report`, exit codes, notify, the
webhook poster, config validation against the schema, and that every probe is named in `docs/control-matrix.md`.
