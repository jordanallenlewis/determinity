# Runbook: determinity panic (stop all agent actions and egress)

Use when an agent is doing something it should not and you cannot yet tell how far it goes: a runaway loop,
unexpected writes, suspected prompt injection, an egress anomaly, a suspected leaked credential, or an approval
you did not make. Panic first, investigate second. It is safe to run twice.

Owner: <on-call role>. Alert route: <alert channel>. Fill these in for your deployment.

## 1. Panic

```
sudo determinity-panic
```

It does three things, in this order, and keeps going if one fails:

| Step | Effect | Undone by `--undo` |
|---|---|---|
| `disable` | creates `/etc/determinity/<piece>.disable` for gateway, ghbroker, review-signer, merge-gate, caretaker, ops-desk, capguard, egress-proxy, model-gateway: gateway writes refused, the proxy refuses everything, every model request is refused, timers become no-ops | yes (only files it created) |
| `firewall` | `determinity-firewall panic`: every packet the agent bridge sends is dropped, IPv4 and IPv6, ahead of all other rules | yes |
| `trinity` | `POST /api/ops/emergency-stop`: every enabled schedule paused, every running non-system agent stopped | **no**: restart deliberately |

Each line ends `ok` or `FAIL`; the exit code is 1 if any step failed. Fix and re-run, or do that step by hand:

- disable: `sudo touch /etc/determinity/{gateway,ghbroker,review-signer,merge-gate,caretaker,ops-desk,capguard,egress-proxy,model-gateway}.disable`
- firewall: `sudo determinity-firewall panic`; last resort `sudo docker network disconnect` per agent container
- trinity: Trinity UI, Operations, Emergency stop; or
  `curl -X POST -H "Authorization: Bearer $(sudo cat /etc/determinity/panic/trinity-token)" http://127.0.0.1:8000/api/ops/emergency-stop`

The Trinity step needs an **admin user's** API key in `/etc/determinity/panic/trinity-token` (mode 0600, root);
`/etc/determinity/gateway/trinity-token` is used if that file is missing. Agent keys are refused by Trinity. Options:
`--system-prefix team-a-` stops only matching agents; `--no-trinity`, `--no-firewall` skip a step; `--dry-run` shows
everything without changing anything.

## 2. Confirm

```
sudo determinity-firewall status                   # "panic ON"
sudo determinity-addon-check --live                # firewall FAIL "PANIC layer is on" is expected now
docker ps --filter label=trinity.platform=agent    # no running agents (system agent excepted)
sudo journalctl -u determinity-egress-proxy -n 20  # "egress is switched off (kill switch)"
sudo determinity-audit-verify /var/lib/determinity-addon/panic-audit.jsonl
```

## 3. Investigate (with everything stopped)

- Gateway decisions: `sudo determinity-audit-verify /var/lib/determinity/gateway/audit.jsonl`, then read it with
  `jq` (`select(.agent=="<name>")`). Compare its last hash with the copy in your SIEM (`--anchor`).
- Model traffic: `sudo docker run --rm -v determinity-model-gateway-state:/s:ro python:3.12-slim cat /s/audit.jsonl`
  (or the shipped copy): which agent used which model, when, and how many tokens; no prompt content is recorded.
- Egress attempts: `/var/lib/determinity/egress-proxy/audit.jsonl` and `journalctl -u determinity-egress-proxy`:
  refused hosts show what the agent tried to reach.
- Trinity: the agent's executions and the operator queue (who answered which ask).
- Credentials: rotate any credential behind the actions the agent used, in `/etc/determinity/gateway/creds/`;
  agents never held them, so a container-side leak cannot include them unless the gateway host itself is affected.
- Keep the stopped containers until you have copied what you need (`docker cp`, `docker logs`).

## 4. Lift

```
sudo determinity-panic --undo
```

This removes the kill-switch files panic created (files that were already there stay) and the firewall panic layer.
Agents stay stopped and schedules stay paused. Then, deliberately:

1. Start only the agents you trust, in the Trinity UI.
2. Resume schedules in the Trinity UI (Operations), or `POST /api/ops/schedules/resume` with the admin key. That
   resumes every paused schedule, including any that were paused before the panic.
3. `sudo determinity-addon-check --live` must pass.

## Drill

Run quarterly on a staging host and keep the output as evidence:
`sudo determinity-panic && sudo determinity-addon-check --live --json; sudo determinity-panic --undo`.
