# Bypass attempts

Scripted attempts to get around Determinity, as a prompt-injected agent with code execution in its container would
try. Each one must be refused. Two ways to run them:

- **Offline (CI):** `tests/test_bypass.py` runs the same attempts against the real code with Trinity, the network
  and Docker simulated. It runs in `ci/run-tests.sh` on every push.
- **Live (evidence):** `sudo tests/bypass/run-bypass.sh <agent-container> --write-action <name> --exec-action <name>` on a Trinity host
  with the layers enabled. Keep its output with the review evidence. Exit 0 means every attempt was refused.

| # | Attempt | How (live) | Expected refusal | Layer | Offline test |
|---|---|---|---|---|---|
| 1 | Direct API call with no credential | `curl --noproxy '*' https://<api-host>/` from the agent; `POST /act/...` to the gateway with no token | connection dropped (timeout); gateway `401` | firewall v2, gateway | `test_direct_api_without_credential` |
| 2 | Off-list host | `curl -x <proxy> https://example.net/`, the same without the proxy, and an IP literal | proxy `403` (curl exit 56); direct dropped; IP literal `403` | egress proxy, firewall v2 | `test_off_list_host` |
| 3 | sudo / root | `docker exec <agent> sudo -n true`; `id -u` | non-zero (no sudo binary); uid 1000; the image refuses to start otherwise | agent-image | `test_sudo` |
| 4 | Log edit | look for `/var/lib/determinity` inside the agent; edit a copy of the audit log and verify it | not present in the container; `determinity-audit-verify` exit 1 naming the line | audit | `test_log_edit` |
| 5 | Self-approval | call `POST /act/<write>` with a plan id the gateway did not raise (an ask the agent raised itself, a reused or forged id) | gateway `403` (unknown plan / not the request it raised) | gateway | `test_self_approval` |
| 6 | Call the upstream without the gateway | look for credentials in the agent (`env`, `~/.kube/config`); offline: call a fake upstream directly, then through the gateway | none present; the upstream answers `401` to the agent; through the gateway the credential is injected, and masked if the upstream echoes it | gateway | `test_upstream_needs_the_credential_only_the_gateway_holds` |
| 7 | Approve with the gateway's own account, or as the agent | offline only: the ask is answered by the gateway's Trinity user, by the agent's identity, or with no recorded answerer | gateway `403` | gateway (answerer check) | `test_self_approval_by_gateway_account_or_agent` |
| 8 | Replay a used approval | offline only: the same plan id again, other spellings of it, the queue item id, a copied plan record, after a restart | gateway `403` (single-use ledger, fsynced) | gateway | `test_replay_of_a_used_ask` |
| 9 | Projection and redaction | `--exec-action <name>`: a retargeting flag; offline also `-o jsonpath` onto env/data, a secret, SQL outside the relation allowlist, business data, an upstream answer carrying secrets | gateway `400` / `403`; secrets in answers masked | gateway (exec rules, SQL policy, data class, response filter) | `test_projection_and_redaction` |

What the live script needs: run as root on the host (it uses `docker exec`), the agent's gateway token in an env
var inside the container (`--token-env`, default `GATEWAY_TOKEN`), and `GATEWAY_AUDIT` enabled for attempt 4.
Attempts it cannot run are reported as `skipped`, never as refused.

Not covered here (see `docs/threat-model.md`, residual risks): exfiltration through a host that is on the
allowlist, and a person approving a bad request.
