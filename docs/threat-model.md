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
 │  determinity-gateway :8780 ── injects credential ──▶ upstream APIs        │ (B3: host → upstream)
 │  determinity-egress-proxy :3128 ── allowlisted names ──▶ internet         │ (B4: host → internet)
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
| F1 read action | agent → gateway `/act` → upstream | agent token, validated params; response (size-capped) | token → ACL → param regex → credential injected on the host |
| F2 write action | agent → `/plan` → gateway raises ask → person approves in Trinity → agent → `/act` → upstream | params bound by sha256; ask text written by the gateway | plan/approval binding, single-use ledger, `approved` audit event before the call |
| F3 web/API egress | agent → egress proxy → allowlisted host | host name, port; TLS tunnelled | per-client FQDN allowlist, private-address block, JSON log + audit |
| F4 direct egress | agent → anything else | anything | firewall v2 drops it (IPv4 and IPv6) |
| F5 platform | agent → Trinity backend / MCP server (same bridge) | the agent's own Trinity key | Trinity's own auth (agent keys cannot answer admin-gated routes) |
| F6 evidence | gateway/proxy/panic → audit file → shipper → off-host | hashes, decisions, no param values | hash chain, fsync, off-host copy, verifier |

## What each layer stops

| Attacker step | Stopped by | How | Evidence |
|---|---|---|---|
| `sudo` to root, then disable in-container guards | agent-image | no sudo, no sudoers, no setuid bits; self-test refuses to start an image that has them | `determinity-addon-check --live` (agent-sudo); `docker exec <agent> sudo -n true` fails |
| Read a credential and call the API directly | gateway + firewall v2 | credentials only on the host; direct connections dropped | `run-bypass.sh` attempt 1; agent `env` holds no upstream credentials |
| Call a write action without approval | gateway | plan raised by the gateway, approved by a person, same params hash, single use | `test_gateway.py`, attempt 5 |
| Approve its own request | gateway | only asks the gateway raised and recorded count; agent-raised asks match nothing | attempt 5; audit `answerer` field |
| Send data to an arbitrary host | egress proxy + firewall v2 | name allowlist per client, IP literals refused, private resolution refused | attempt 2; proxy log of refused hosts |
| Reach the LAN, VPN peers, cloud metadata | firewall v2 + proxy | default-deny; proxy refuses names resolving to private/link-local | `determinity-firewall status`; proxy `private address` refusals |
| Use IPv6 around IPv4 rules | firewall v2 | every IPv6 packet in/out of the bridge dropped | nft `iifname ... ipv6 drop` rules |
| Edit or delete the record of what it did | audit | logs live on the host; hash chain; off-host copy | attempt 4; `determinity-audit-verify --anchor` |
| Keep going during an incident | panic | kill switches, firewall panic layer, Trinity emergency stop | `docs/runbooks/panic.md` drill output |
| Silently weaken a control (timer stopped, rules flushed) | live check | `--live` exits non-zero for alerting | alert history on the check's exit status |

## Residual risks (accepted or tracked)

- **Allowed hosts as channels.** The proxy sees names, not content. Anything allowed (including the model API) can
  carry data out. Keep the list short; prefer hosts that cannot store arbitrary data for later retrieval.
- **Approver error.** The gateway guarantees the person saw the exact params; it cannot make them read carefully.
- **The gateway's Trinity key** is a user-scoped admin key that could answer asks; keep it root-only. A non-answering
  key (or an answerer check) is planned.
- **Platform reach.** Agents still reach Trinity's backend and MCP server on the bridge with their own keys; Trinity's
  authorization is the control there.
- **Exemptions by address.** Firewall exemptions for platform containers are read at apply time; re-apply after they
  restart.
- **Tail truncation** of a local audit file is only visible against the off-host copy.
- **Host compromise** defeats every layer here; harden and patch the host separately.
