# Threat model

Scope: one host running a self-hosted Trinity (backend, scheduler, MCP server, Postgres, Redis, Vector) and its agent
containers, with Determinity installed beside it. Generic: replace the example hosts with your own.

## Attacker

**A prompt-injected agent with code execution in its own container.** Anything the agent reads (a web page, an
issue, a merge-request diff, a file in its repository, a tool result) can contain instructions, and the model may
follow them. Assume the attacker then controls every process the agent can start, as uid 1000 (`developer`),
inside the container: shell, Python, Node, curl, git, Claude Code with all its tools. Its goals: act without a
person's approval, take credentials, send data out, reach other systems, persist, and cover its tracks.

Out of scope: an attacker with root on the host, a malicious Trinity administrator, a compromised upstream image
(see supply chain in `control-matrix.md`), and a person who approves a bad request after reading it.

## Trust boundaries

```
 people ──HTTPS──▶ [reverse proxy + sign-in] ──▶ Trinity backend/UI          (B1: people → platform)
                                                    │  operator queue (asks, answers)
                                                    ▼
 ┌──────────────────────────── host ────────────────────────────────────────┐
 │  root-only: gateway creds, plans/ledger, audit logs, firewall, configs   │ (B2: container → host)
 │  determinity-gateway :8780 (container, uid 10001, creds volume 0600)      │
 │      ── injects credential / runs CLI ──▶ upstream APIs, clusters, DBs    │ (B3: host → upstream)
 │  determinity-egress-proxy :3128 ── allowlisted names ──▶ internet         │ (B4: host → internet)
 │  determinity-model-gateway :8791 (container, AWS credential volume 0600)  │
 │      ── SigV4, pinned region and models ──▶ Amazon Bedrock (HTTPS)        │ (B7: host → model provider)
 │        ▲            ▲                                                     │
 │  ══════╪════════════╪═══ agent bridge 172.28.0.0/16 (default-deny) ══════ │
 │  ┌─────┴──────┐ ┌───┴────────┐                                           │
 │  │ agent A    │ │ agent B    │  uid 1000, no sudo, no setuid, no creds   │ (B5: agent ↔ agent)
 │  └────────────┘ └────────────┘                                           │
 └──────────────────────────────────────────────────────────────────────────┘
          audit lines ──Vector/Alloy──▶ SIEM / CloudWatch / Loki              (B6: host → off-host evidence)
```

## Data flows

| Flow | Path | What crosses | Control |
|---|---|---|---|
| F1 read action | agent → gateway `/act` → upstream | agent token (and source address), validated params; response filtered | identity → ACL → data class → param regex / list rules / SQL policy → rate limits → credential injected on the host → response filter (redaction, field drop/keep, size cap) |
| F2 write action | agent → `/plan` → precheck → gateway raises ask(s) → person approves in Trinity → agent → `/act` → precheck again → upstream | params bound by sha256; ask text written by the gateway | plan/approval binding, answerer is a person who is neither the gateway's account nor the agent (distinct people for two approvals), exact option, unexpired, single-use ledger, `once_per`, `approved` audit event before the call |
| F7 exec action | agent → gateway `/act` → CLI run by the gateway (argv template, gateway-held kubeconfig) | validated scalars and list items; command output filtered | fixed argv[0] and target flags, no shell, fixed env, flag refusal in every spelling, deny patterns, caps, timeout, output redaction |
| F3 web/API egress | agent → egress proxy → allowlisted host | host name, port; TLS tunnelled | per-client FQDN allowlist, private-address block, JSON log + audit |
| F4 direct egress | agent → anything else | anything | firewall v2 drops it (IPv4 and IPv6) |
| F5 platform | agent → Trinity backend / MCP server (same bridge) | the agent's own Trinity key | Trinity's own auth (agent keys cannot answer admin-gated routes) |
| F6 evidence | gateway/proxy/model gateway/panic → audit file → shipper → off-host | hashes, decisions, token counts, no param values or prompt content | hash chain, fsync, off-host copy, verifier |
| F8 model traffic | Claude Code in the agent → model gateway `/model/<id>/invoke[-with-response-stream]` → Bedrock | prompts and answers (content passes, is never logged); agent's gateway token | only the two invoke paths; identity; model allow-list and mapping; body and `max_tokens` ceilings; daily budget; new request built by the gateway (agent's auth and `x-amz-*` headers dropped), signed with the gateway-held credential for the pinned region; audit event per request |

## What each layer stops

| Attacker step | Stopped by | How | Evidence |
|---|---|---|---|
| `sudo` to root, then disable in-container guards | agent-image | no sudo, no sudoers, no setuid bits; self-test refuses to start an image that has them | `determinity-addon-check --live` (agent-sudo); `docker exec <agent> sudo -n true` fails |
| Read a credential and call the API directly | gateway + firewall v2 | credentials only on the host; direct connections dropped | `run-bypass.sh` attempt 1; agent `env` holds no upstream credentials |
| Take the model credential (AWS keys, Bedrock API key, Anthropic key) and use it elsewhere | model gateway + agent image | the AWS credential exists only in the model gateway's volume; agents run Bedrock mode with `CLAUDE_CODE_SKIP_BEDROCK_AUTH` and hold only a gateway token that AWS does not accept | `docker exec <agent> env` (no `AWS_*` keys, no `ANTHROPIC_API_KEY`); `test_model_gateway.py` (header stripping, signature) |
| Use a model, region or volume the operator did not approve | model gateway | region pinned in the gateway's config; path model id must map to a configured id the agent may use; `max_tokens` ceiling; daily token and request budgets | audit `refuse` events with `detail.reason`; `test_model_gateway.py` (ModelMapping, budgets) |
| Repoint Claude Code at its own endpoint or switch provider | agent image (routing pins + policy env) | the Bedrock base URL and Bedrock mode are root-owned managed settings that beat user, project and process env | `docker exec <agent> cat /etc/claude-code/managed-settings.d/6*.json`; `test_agent_image.py` |
| Call a write action without approval | gateway | plan raised by the gateway, approved by a person, same params hash, single use | `test_gateway.py`, attempt 5 |
| Approve its own request | gateway | only asks the gateway raised and recorded count; agent-raised asks match nothing | attempt 5; audit `answerer` field |
| Get an approval answered with the gateway's own Trinity key or the agent's identity | gateway (answerer check) | the answerer must be recorded and must not be in `GATEWAY_SELF_PRINCIPALS`, the agent's name or its `trinity_principals`; two approvals need two people | attempt 7 (`test_self_approval_by_gateway_account_or_agent`) |
| Replay a used approval, or post twice for one object version | gateway | fsynced ledger of plan ids, queue item ids and `once_per` keys, checked before every write; ids normalised | attempt 8 (`test_replay_of_a_used_ask`) |
| Act on an object whose state changed after approval | gateway (precheck) | the precheck read runs again right before the write; a mismatch refuses without spending the approval | `test_gateway_v2.py` (Precheck) |
| Read business or tenant data | gateway (data class) | every action carries a data class; agents are cleared for metadata and internal only unless granted | attempt 9; `acl.json` clearance |
| Retarget a CLI or project secrets out of it (`--context`, `-n`, `-o jsonpath={.data}`, `secret/x`) | gateway (exec rules) | forced argv elements; refused flags in every spelling; deny patterns; no shell | attempt 9 (`test_projection_and_redaction`) |
| Read tables outside the allowlist through a SQL action | gateway (SQL policy) | single SELECT/WITH statement, relation allowlist, no DML/DDL, conservative quoting rules | attempt 9; `test_gw_policy.py` (Sql) |
| Get a credential back in an answer (an upstream that echoes it, a kubeconfig printed by a CLI) | gateway (response filter) | the gateway masks every credential it holds for the action and credential-shaped values | attempt 6 and 9 |
| Use a stolen gateway token from another container | gateway (identity) | `GATEWAY_IDENTITY=token+source_ip`: the token only works from the agent's registered address | `test_gateway_v2.py` (identity) |
| Flood an upstream or the approval queue | gateway | per-action, per-agent and per-agent-action rate limits; plans per hour | `test_gateway_v2.py` (Rates) |
| Send data to an arbitrary host | egress proxy + firewall v2 | name allowlist per client, IP literals refused, private resolution refused, a tunnel's TLS SNI must be its CONNECT host; not stopped: another site behind an allowed name on a CDN that routes by `Host` (residual risks) | attempt 2; proxy log of refused hosts |
| Reach the LAN, VPN peers, cloud metadata | firewall v2 + proxy | default-deny; proxy refuses names resolving to private/link-local | `determinity-firewall status`; proxy `private address` refusals |
| Use IPv6 around IPv4 rules | firewall v2 | every IPv6 packet in/out of the bridge dropped | nft `iifname ... ipv6 drop` rules |
| Edit or delete the record of what it did | audit | logs live on the host; hash chain; off-host copy | attempt 4; `determinity-audit-verify --anchor` |
| Keep going during an incident | panic | kill switches, firewall panic layer, Trinity emergency stop | `docs/runbooks/panic.md` drill output |
| Silently weaken a control (timer stopped, rules flushed) | live check, attest | `--live` exits non-zero for alerting; `determinity-attest` re-proves each control from inside the agents and records each run in a hash chain | alert history on the check's exit status; attest reports and `attest-audit.jsonl` |

## Residual risks (accepted or tracked)

- **Allowed hosts as channels.** The proxy sees names, not content. Anything allowed (including the model API) can
  carry data out. Keep the list short; prefer hosts that cannot store arbitrary data for later retrieval. The model
  gateway records who sent how much to which model, not what was sent.
- **CDN fronting behind an allowed name.** The proxy checks the TLS SNI of a tunnel, not the HTTP `Host` header,
  which is encrypted. A CDN that routes by `Host` (Fastly, for customers without its SNI/Host check) serves its other
  sites through a tunnel opened for an allowed name: `Host: www.reddit.com` through `pypi.org` reaches Reddit. ECH
  with the allowed name as its outer name does the same. The example's Fastly-fronted names (`pypi.org`,
  `files.pythonhosted.org`, `*.githubusercontent.com`) are marked in `config.example.json`; where egress must be
  bounded, use internal mirrors instead. Closing it in the proxy would need TLS interception.
- **Model budgets overshoot under concurrency.** A budget is checked before a request and charged after it; parallel
  requests can exceed it by their combined size. Usage that cannot be parsed is charged the request's `max_tokens`.
- **Stock agent image.** Without the hardened image's policy env, an agent can turn Bedrock mode off; it then reaches
  only the Anthropic API, which must be closed (no platform key, not on the proxy allowlist).
- **Approver error.** The gateway guarantees the person saw the exact params; it cannot make them read carefully.
- **The gateway's Trinity key** is a user-scoped admin key. It can still answer asks inside Trinity, but the gateway
  refuses any approval answered by its own account (`GATEWAY_SELF_PRINCIPALS`) or with no recorded answerer, so such
  an answer buys nothing. It stays in the credential volume; a key that can raise but not answer asks is an upstream
  request.
- **Precheck time of use.** The precheck runs right before the write, but the state can change in between.
- **Pattern-based redaction and a conservative SQL tokenizer.** Both refuse or mask what they recognise; prefer
  `keep_fields` projections, narrow actions and least-privileged upstream credentials over relying on them.
- **Source-address identity** depends on stable bridge addresses; Docker can reassign them when containers are
  re-created. Pin addresses or use token identity.
- **Platform reach.** Agents still reach Trinity's backend and MCP server on the bridge with their own keys; Trinity's
  authorization is the control there.
- **Exemptions by address.** Firewall exemptions for platform containers are read at apply time; re-apply after they
  restart.
- **Tail truncation** of a local audit file is only visible against the off-host copy.
- **Host compromise** defeats every layer here; harden and patch the host separately.
