# Control matrix

Each control, the component that implements it, how to show it is in force, and the test that proves its logic.
Run the evidence commands on the Trinity host as root. `<agent>` is a running agent container.

| # | Control | Component | Evidence command (expected result) | Automated test |
|---|---|---|---|---|
| C1 | Agents run non-root, without sudo or setuid binaries | `layer/agent-image` | `docker exec <agent> sudo -n true` (non-zero); `docker exec <agent> id -u` (1000); `determinity-addon-check --live` (agent-sudo PASS) | `layer/agent-image/test_agent_image.py`, `tests/test_bypass.py::test_sudo` |
| C2 | Image refuses to start if it offers root | `determinity-selftest` via `determinity-entry` | `docker run --rm --entrypoint /usr/local/bin/determinity-selftest <image> --strict` (exit 0) | `test_agent_image.py` (SelfTest, Entry) |
| C3 | No credentials in agent containers; every API, cluster and database call through the gateway | `layer/gateway` (container) | `docker exec <agent> env` (only the gateway token and Trinity's own agent key); `gateway-secret list` (uid 10001, mode 0600); `gateway.py --check` (exit 0) | `test_gateway.py`, `test_gateway_package.py`, `tests/test_bypass.py::test_upstream_needs_the_credential_only_the_gateway_holds` |
| C4 | Writes need a person's approval of the exact params, once; never answered by the gateway's own account or the agent | `layer/gateway` | `docker logs determinity-gateway` (plan → approved → allow); audit events with `ask_id`, `answerer`; `gateway.py --check` (no `GATEWAY_SELF_PRINCIPALS` warning) | `test_gateway.py`, `test_gateway_v2.py` (Approvals), `tests/test_bypass.py::test_self_approval`, `::test_self_approval_by_gateway_account_or_agent`, `::test_replay_of_a_used_ask` |
| C5 | Default-deny egress for the agent bridge, IPv6 dropped | `layer/firewall` (v2) | `determinity-firewall status` (rules loaded); `determinity-firewall apply --dry-run` (rules as reviewed) | `layer/firewall/test_firewall_v2.py` |
| C6 | Internet only to allowlisted names, per client | `layer/egress-proxy` | `determinity-egress-proxy --decide <agent-ip> example.net 443` (refuse); `journalctl -u determinity-egress-proxy` | `layer/egress-proxy/test_egress_proxy.py` |
| C7 | No access to private ranges or cloud metadata | firewall v2 + proxy `block_private_destinations` | `docker exec <agent> curl -m 5 http://169.254.169.254/` (fails) | `test_egress_proxy.py` (private resolution), `test_firewall_v2.py` |
| C8 | Tamper-evident audit of every decision | `lib/audit.py`, gateway `GATEWAY_AUDIT`, proxy `audit_log`, panic | `determinity-audit-verify /var/lib/determinity/gateway/audit.jsonl` (OK) | `tests/test_audit.py`, `layer/gateway/test_gateway_audit.py` |
| C9 | Audit shipped off the host | Vector/Alloy (`layer/audit`) | last hash on the host equals the last hash in the SIEM: `determinity-audit-verify --anchor <hash> <file>` | `tests/test_audit.py::test_truncated_tail_needs_an_anchor` |
| C10 | Kill switch for everything at once | `bin/determinity-panic` | `determinity-panic --dry-run`; drill output (see runbook) | `tests/test_panic.py` |
| C11 | Controls are monitored | `determinity-addon-check --live` | `determinity-addon-check --live --json` (result pass); alert on non-zero exit | `tests/test_check_live.py` |
| C12 | Installed files unchanged since install | `determinity-addon-check` | `determinity-addon-check --no-log` (clean) | `tests/test_check.py` |
| C13 | Only tested upstream versions | `install.sh`, `layer/agent-image/build.sh` | `install.sh --dry-run` / `build.sh --dry-run` on an untested tag (refused, exit 2) | `tests/test_installer.py`, `test_agent_image.py` (BuildScript) |
| C14 | Bypass attempts fail | all of the above | `tests/bypass/run-bypass.sh <agent> --write-action <name>` (all refused) | `tests/test_bypass.py` |
| C15 | Sign-in in front of the UI | `layer/caddy` (or your SSO proxy) | `curl -sI https://<trinity-host>/` (redirect to sign-in) | (manual) |
| C16 | Data classification: agents read only the classes they are cleared for (default metadata, internal) | gateway `data_class` + ACL `clearance` | `jq '.agents[].clearance' acl.json`; `gw <business action>` from an uncleared agent (exit 2) | `test_gateway_v2.py` (DataClassAndIdentity), `test_bypass.py::test_projection_and_redaction` |
| C17 | CLI access only through fixed argv templates (forced target, flag and value rules, no shell) | gateway exec actions (`gw_exec.py`) | `gw k8s.read --param verb=get --json-param 'args=["pods","-n","x"]'` (exit 2) | `test_gw_policy.py` (Exec), `test_gateway_v2.py` (ExecActions) |
| C18 | SQL limited to single SELECTs over allowlisted relations | gateway SQL policy (`gw_sql.py`) | `gw <sql action> --param sql="SELECT * FROM other.t"` (exit 2) | `test_gw_policy.py` (Sql), `test_gateway_v2.py` (SqlParam) |
| C19 | Answers redacted and projected before an agent sees them | gateway response filters (`gw_filters.py`) | `jq '.[].response' actions.json` | `test_gw_policy.py` (Filters), `test_gateway_v2.py` (HttpFilters) |
| C20 | Writes re-check the live state right before acting; one write per object version | gateway `precheck`, `once_per` | audit: `refuse` events with 409 for changed state | `test_gateway_v2.py` (Precheck, Approvals) |
| C21 | Per-agent identity and rate limits | gateway `GATEWAY_IDENTITY`, ACL `sources`, `rate`, `action_rate` | `gateway.py --check` (identity line); `docker logs determinity-gateway` (429s) | `test_gateway_v2.py` (DataClassAndIdentity, Rates, OverHttp) |
| C22 | Gateway policy is validated before it is used | `actions.schema.json`, `acl.schema.json`, `--check` | `gateway.py --check` in CI on the config repository (exit 0) | `test_gateway_package.py` (CheckCli), `test_gw_policy.py` (Schema) |
| C23 | Two-person approval for high-risk writes | gateway `approvals_required: 2` | two asks per plan in the operator queue; audit `answerer` lists both | `test_gateway_v2.py::Approvals::test_two_approvals_from_different_people` |

Not covered by Determinity (record them as gaps or as handled elsewhere): model/provider endpoint approval, the
classification of the upstream data itself (Determinity enforces the class you declare per action), backups and restore, upstream image signing and SBOMs, and joiner/mover/leaver
for the people who approve requests.
