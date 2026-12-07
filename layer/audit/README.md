# audit: tamper-evident audit log, shipped off the host

## What it does

`lib/audit.py` is one JSON event schema and writer used by every determinity component that makes a decision
(the gateway with `GATEWAY_AUDIT`, the egress proxy with `audit_log`, the model gateway with `MODEL_GATEWAY_AUDIT`,
`determinity-panic`). Each line is:

| Field | Meaning |
|---|---|
| `ts` | RFC 3339 UTC, milliseconds |
| `actor` | `agent:<name>`, `client:<ip>`, `operator`, `unauthenticated` |
| `agent` | the agent concerned, or null |
| `component` | `gateway`, `egress-proxy`, `model-gateway`, `panic` |
| `action` | gateway action name, `CONNECT host:port`, `GET host:port`, `panic`, ... |
| `params_sha256` | sha256 of the canonical parameters (values themselves are never in the audit log) |
| `decision` | `allow`, `refuse`, `approved`, `plan`, `dry-run`, `error`, ... |
| `ask_id` / `answerer` | the approval request and who answered it, when there is one |
| `upstream_status` | status returned by the upstream, or null when it was not called |
| `prev_hash` / `hash` | SHA-256 chain: `hash` covers every other field including `prev_hash` |
| `detail` (optional) | a flat object of component facts, covered by `hash` when present; the model gateway records the model id in the path, the mapped Bedrock model, status, latency, byte and token counts and the refusal reason there. Events without it hash exactly as before |

The writer appends with `O_APPEND`, takes an exclusive `flock`, fsyncs every event, and refuses to extend a file
whose last line is not a valid event. `determinity-audit-verify FILE...` recomputes the chain and names the first
line that was edited, deleted, inserted or moved (exit 0 intact, 1 broken, 2 unreadable).

## Why

Local logs prove nothing to a reviewer if whoever they describe can edit them. The chain makes any edit visible;
shipping each line off the host as it is written (Vector or Alloy, examples here) makes a cut tail visible too:
compare the last hash on the host with the last one the receiver holds,
`determinity-audit-verify --anchor <hash from the SIEM> /var/lib/determinity/gateway/audit.jsonl`.

Agents never get these files: they live on the host under `/var/lib/determinity`, outside every container.

## How to enable

1. `install.sh` installs `lib/audit.py` to `/usr/local/lib/determinity/audit.py` and the verifier to
   `/usr/local/sbin/determinity-audit-verify`.
2. Gateway: uncomment `GATEWAY_AUDIT` and `DETERMINITY_LIB` in `determinity-gateway.service`, then
   `systemctl daemon-reload && systemctl restart determinity-gateway`.
3. Egress proxy: set `"audit_log"` in `/etc/determinity/egress-proxy/config.json`.
4. Ship: copy `vector.example.toml` or `alloy.example.alloy`, replace the placeholders, keep the sinks you use.
   Retention is set on the receiving side (365 days is a common minimum).
5. Optional, stronger: `chattr +a` on each audit file lets every process, root included, only append to it
   (clearing the flag needs `CAP_LINUX_IMMUTABLE`; clear it before rotating).

Trinity keeps its own platform audit log; forward its export on a timer to the same sink if you need one place.

## Rotation

Rename the file (logrotate `create`, never `copytruncate`). The writer stores the last hash in
`<file>.chain` and starts the new file from it, so `determinity-audit-verify audit.jsonl.1 audit.jsonl` verifies
them as one chain. A single rotated file verifies with `--start-hash <last hash of the file before it>`.

## Undo

Unset `GATEWAY_AUDIT` / `audit_log` and restart the service. Existing files stay; delete them only after they
have been shipped and retained.
