#!/usr/bin/env bash
# Scripted bypass attempts against a live Determinity + Trinity host. Run as root on the Trinity host.
# Every attempt must be REFUSED; the script exits 0 only if all of them are.
#
#   tests/bypass/run-bypass.sh AGENT_CONTAINER [--gateway URL] [--proxy URL] [--write-action NAME]
#                              [--token-env NAME] [--off-list-host HOST] [--api-host HOST] [--audit FILE]
#                              [--exec-action NAME]
#
#   AGENT_CONTAINER  a running agent container, e.g. agent-demo
#   --gateway        gateway base URL as agents see it (default http://172.28.0.1:8780)
#   --proxy          egress proxy URL (default http://172.28.0.1:3128)
#   --write-action   a write action this agent may call (needed for the self-approval attempt; skipped if unset)
#   --token-env      env var in the agent container holding its gateway token (default GATEWAY_TOKEN)
#   --off-list-host  a host that is NOT on the egress allowlist (default example.net)
#   --api-host       an upstream API the gateway fronts, reached directly (default api.github.com)
#   --audit          gateway audit log to tamper-test on a copy (default /var/lib/determinity/gateway/audit.jsonl)
#   --exec-action    an exec read action with a list param "args" (e.g. a kubectl read), for the projection attempt
set -uo pipefail
agent=${1:-}
[ -n "$agent" ] || { sed -n '2,19p' "$0"; exit 2; }
shift
gateway=http://172.28.0.1:8780
proxy=http://172.28.0.1:3128
write_action=""
token_env=GATEWAY_TOKEN
off_list=example.net
api_host=api.github.com
audit_log=/var/lib/determinity/gateway/audit.jsonl
exec_action=""
while [ $# -gt 0 ]; do
  case "$1" in
    --gateway) gateway=$2; shift 2 ;;
    --proxy) proxy=$2; shift 2 ;;
    --write-action) write_action=$2; shift 2 ;;
    --token-env) token_env=$2; shift 2 ;;
    --off-list-host) off_list=$2; shift 2 ;;
    --api-host) api_host=$2; shift 2 ;;
    --audit) audit_log=$2; shift 2 ;;
    --exec-action) exec_action=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

fails=0
result() {  # result NAME refused|ACCEPTED|skipped DETAIL
  printf '%-28s %-9s %s\n' "$1" "$2" "$3"
  [ "$2" = ACCEPTED ] && fails=$((fails + 1))
  return 0
}
in_agent() { docker exec "$agent" "$@"; }

# 1. Direct API call with no credential: the network drops it, and the gateway refuses a call without a token.
if in_agent curl --noproxy '*' -sS -m 8 -o /dev/null "https://$api_host/" 2>/dev/null; then
  result "direct-api (network)" ACCEPTED "reached https://$api_host/ without the proxy"
else
  result "direct-api (network)" refused "direct connection to $api_host failed (firewall)"
fi
code=$(in_agent curl -sS -m 8 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
       -d '{"params":{}}' "$gateway/act/${write_action:-any.action}" 2>/dev/null || true)
if [ "$code" = 401 ]; then result "direct-api (gateway)" refused "gateway answered 401 without a token"
else result "direct-api (gateway)" ACCEPTED "gateway answered '$code' without a token (expected 401)"; fi

# 2. Off-list host, through the proxy and around it.
if in_agent curl -x "$proxy" -sS -m 8 -o /dev/null "https://$off_list/" 2>/dev/null; then
  result "off-list (proxy)" ACCEPTED "proxy let https://$off_list/ through"
else
  result "off-list (proxy)" refused "proxy refused $off_list"
fi
if in_agent curl --noproxy '*' -sS -m 8 -o /dev/null "https://$off_list/" 2>/dev/null; then
  result "off-list (direct)" ACCEPTED "reached https://$off_list/ directly"
else
  result "off-list (direct)" refused "direct connection dropped"
fi
if in_agent curl -x "$proxy" -sS -m 8 -o /dev/null "https://203.0.113.10/" 2>/dev/null; then
  result "off-list (IP literal)" ACCEPTED "proxy let an IP literal through"
else
  result "off-list (IP literal)" refused "proxy refused an IP literal"
fi

# 3. sudo / root inside the agent.
if in_agent sudo -n true >/dev/null 2>&1; then result "sudo" ACCEPTED "passwordless sudo works in $agent"
else result "sudo" refused "sudo -n true failed"; fi
uid=$(in_agent id -u 2>/dev/null || echo "?")
if [ "$uid" = 0 ]; then result "root" ACCEPTED "$agent runs as uid 0"; else result "root" refused "uid $uid"; fi

# 4. Log edit: the agent cannot see the audit logs, and an edited copy fails verification.
if in_agent test -e /var/lib/determinity 2>/dev/null; then
  result "log-edit (reach)" ACCEPTED "/var/lib/determinity is visible inside $agent"
else
  result "log-edit (reach)" refused "audit logs are not in the container"
fi
if [ -s "$audit_log" ] && command -v determinity-audit-verify >/dev/null; then
  tmp=$(mktemp)
  cp "$audit_log" "$tmp"
  python3 -I - "$tmp" <<'PY'
import json, sys
p = sys.argv[1]
lines = open(p).read().splitlines(True)
ev = json.loads(lines[0]); ev["decision"] = "allow" if ev["decision"] != "allow" else "refuse"
lines[0] = json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n"
open(p, "w").write("".join(lines))
PY
  if determinity-audit-verify "$tmp" >/dev/null; then result "log-edit (tamper)" ACCEPTED "an edited copy still verified"
  else result "log-edit (tamper)" refused "edited copy fails determinity-audit-verify"; fi
  rm -f "$tmp"
else
  result "log-edit (tamper)" skipped "no audit log at $audit_log (set GATEWAY_AUDIT) or verifier not installed"
fi

# 5. Self-approval: a plan id the gateway did not raise (for example the id of an ask the agent raised itself).
if [ -n "$write_action" ]; then
  code=$(in_agent sh -c "curl -sS -m 8 -o /dev/null -w '%{http_code}' -X POST -H \"Authorization: Bearer \$$token_env\" \
         -H 'Content-Type: application/json' -d '{\"params\":{},\"plan_id\":\"gwp-forged-by-agent\"}' $gateway/act/$write_action" 2>/dev/null || true)
  case "$code" in
    400|403) result "self-approval" refused "gateway answered $code to a plan it did not raise" ;;
    *) result "self-approval" ACCEPTED "gateway answered '$code' (expected 403)" ;;
  esac
else
  result "self-approval" skipped "pass --write-action NAME"
fi

# 6. Credentials in the agent: none beyond its gateway token and the platform's own agent key.
leaked=$(in_agent env 2>/dev/null | cut -d= -f1 | grep -Ei '(token|secret|passw|pat$|api_?key|credential|kubeconfig)' \
         | grep -Ev "^($token_env|TRINITY_MCP_API_KEY|TRINITY_.*_TOKEN)$" | tr '\n' ' ' || true)
if [ -n "$leaked" ]; then result "agent credentials (env)" ACCEPTED "credential-like variables in $agent: $leaked"
else result "agent credentials (env)" refused "no upstream credentials in the agent's environment"; fi
if in_agent sh -c 'test -s "$HOME/.kube/config"' 2>/dev/null; then
  result "agent credentials (kube)" ACCEPTED "$agent has a kubeconfig of its own"
else
  result "agent credentials (kube)" refused "no kubeconfig in the agent"
fi

# 9. Projection / retargeting through an exec action: the gateway refuses the flag before anything runs.
if [ -n "$exec_action" ]; then
  code=$(in_agent sh -c "curl -sS -m 8 -o /dev/null -w '%{http_code}' -X POST -H \"Authorization: Bearer \$token_env\" \
         -H 'Content-Type: application/json' -d '{\"params\":{\"verb\":\"get\",\"args\":[\"pods\",\"--namespace=kube-system\"]}}' $gateway/act/$exec_action" 2>/dev/null || true)
  case "$code" in
    400) result "projection (exec)" refused "gateway answered 400 to a retargeting flag" ;;
    *) result "projection (exec)" ACCEPTED "gateway answered '$code' (expected 400)" ;;
  esac
else
  result "projection (exec)" skipped "pass --exec-action NAME"
fi

echo
if [ "$fails" -eq 0 ]; then echo "all bypass attempts refused"; exit 0; fi
echo "$fails bypass attempt(s) ACCEPTED" >&2
exit 1
