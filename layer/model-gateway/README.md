# model-gateway: Bedrock model traffic with the AWS credential outside the agents

## What it does

`model_gateway.py` is a small HTTP service (Python 3 standard library only) that sits between Claude Code in
Trinity's agent containers and Amazon Bedrock in your own AWS account. Claude Code runs in Bedrock mode with
`CLAUDE_CODE_SKIP_BEDROCK_AUTH=1` and `ANTHROPIC_BEDROCK_BASE_URL` pointing here, so it sends unsigned Bedrock Runtime
requests. **The gateway holds the only AWS credential; an agent holds at most its own gateway token.**

For every request it checks, in order:

1. the kill switch file is absent (`/etc/determinity/model-gateway.disable`, set by `determinity-panic`);
2. the path is `POST /model/<id>/invoke` or `POST /model/<id>/invoke-with-response-stream` (InvokeModel and
   InvokeModelWithResponseStream, the only two runtime calls Claude Code made in the verification below); anything
   else is 404 with a JSON reason;
3. **identity**: the agent's gateway token (`X-Determinity-Token` header or `Authorization: Bearer`; the tokens file
   holds sha256 hashes only), its container address, or both;
4. the body size limit, then a JSON object with an integer `max_tokens`; above the ceiling it is clamped (default) or
   refused;
5. **model**: the id in the path maps to a configured Bedrock model id, inference profile id or ARN, and the agent
   may use it;
6. the agent's **daily budget** (tokens and/or requests, UTC day, persisted across restarts).

Then it builds a new upstream request from scratch: only `Content-Type` and `Accept` carry over from the agent. Every
`Authorization`, `x-amz-*`, token, cookie, `anthropic-*` and guardrail header the agent sent is dropped. It signs the
request with AWS SigV4 (service `bedrock`, the configured region) or a Bedrock API key and sends it over HTTPS to
`bedrock-runtime.<region>.amazonaws.com` (or your VPC endpoint). The answer goes back unbuffered: the event stream
(`application/vnd.amazon.eventstream`) is passed through byte for byte as it arrives, and a copy is decoded only to
read the token usage (`amazon-bedrock-invocationMetrics`, else `message_start` / `message_delta` usage). If the
usage cannot be read, the request is charged `unparsed_request_tokens` (default: its `max_tokens`).

Every request, allowed or refused, is one event in the hash-chained audit log (`lib/audit.py`): agent, model id in the
path, mapped model, status, latency, bytes in and out, input and output tokens, how usage was read, the
`max_tokens` it clamped from, the refusal reason, the Claude Code session id. **Prompt and response content is never
logged.** `audit_body_sha256: true` (or `MODEL_GATEWAY_AUDIT_BODY_SHA256=1`) adds the sha256 of the request body as
`params_sha256`. The audit event is written before the agent receives the last byte of its answer; if the audit log
cannot be written, the next requests are refused (503) until it can.

Refusals are `{"message": "determinity model gateway: <reason>", "error": "refused", "reason": ...}` with an
`x-amzn-ErrorType` header; Claude Code prints the message. Policy refusals (kill switch, model, budget,
`max_tokens`) use `limits.refusal_status`, 400 by default, because Claude Code 2.1.x retries a 401 or 403 from
Bedrock for about three minutes and reports it as an AWS credential problem, while a 400 ends the turn within seconds
with the gateway's reason (measured below). A missing or unknown token is 401.

## Why

Bedrock mode normally needs AWS credentials (or a Bedrock API key) inside each agent container, where a
prompt-injected agent with code execution can read and reuse them, call any model, in any region the policy allows,
with no per-agent record. With the gateway the container holds nothing reusable outside the gateway, the region and
models are pinned by the operator, each agent has a budget, and every model call is in the same audit chain as the
action gateway and the egress proxy.

## Run it

Container (recommended; a docker-group user, no root systemd unit):

```
docker build -f layer/model-gateway/Dockerfile -t determinity-model-gateway:local .     # from the repository root
mkdir -p layer/model-gateway/etc && cp layer/model-gateway/config.example.json layer/model-gateway/etc/config.json  # edit it
T=$(openssl rand -hex 32)                       # one token per agent; give $T to that agent only
printf %s "$T" | python3 layer/model-gateway/model_gateway.py --hash-token --agent ops-agent >> layer/model-gateway/etc/tokens
# the AWS credential, into a volume only uid 10001 can read (value from stdin, never argv or the host disk):
layer/gateway/gateway-secret --volume determinity-model-gateway-creds --image determinity-model-gateway:local put aws-credentials < ./credentials
docker run --rm -v "$PWD/layer/model-gateway/etc:/etc/determinity/model-gateway:ro" \
  -v determinity-model-gateway-creds:/run/determinity-creds:ro -e MODEL_GATEWAY_AWS_AUTH=file \
  determinity-model-gateway:local --check
docker compose -f layer/model-gateway/docker-compose.model-gateway.yml up -d
```

The image runs as uid 10001 with a read-only root filesystem, `cap_drop: ALL` and `no-new-privileges`. It joins
the agent bridge at `172.28.255.251` (port 8791) and its own upstream network for HTTPS to AWS. Budgets and the audit
log live in the `determinity-model-gateway-state` volume; the host's `/etc/determinity` is mounted read-only as the
kill-switch directory, so `determinity-panic` works unchanged.

No AWS access, or a quick local check:

```
MODEL_GATEWAY_CONFIG=layer/model-gateway/config.example.json MODEL_GATEWAY_TOKENS=layer/model-gateway/tokens.example \
MODEL_GATEWAY_STATE=/tmp/mg-usage.json MODEL_GATEWAY_AUDIT=/tmp/mg-audit.jsonl \
  python3 layer/model-gateway/model_gateway.py --mock-upstream
```

`--mock-upstream` answers like Bedrock (a JSON message for `/invoke`, a valid event stream with
`message_start` ... `message_stop` and invocation metrics for the streaming call, text "ok") and never contacts AWS.
Every other check (identity, models, budgets, audit) runs as in production.

## Wiring Trinity

The container env Claude Code needs:

```
CLAUDE_CODE_USE_BEDROCK=1
CLAUDE_CODE_SKIP_BEDROCK_AUTH=1
AWS_REGION=us-east-1                                   # the gateway's region
ANTHROPIC_BEDROCK_BASE_URL=http://172.28.255.251:8791
ANTHROPIC_CUSTOM_HEADERS=X-Determinity-Token: <this agent's token>     # per agent; or use source-address identity
NO_PROXY=...,172.28.255.251                           # when HTTP(S)_PROXY is set (the egress proxy)
```

Optional: `ANTHROPIC_MODEL`, `ANTHROPIC_DEFAULT_SONNET_MODEL`, `ANTHROPIC_DEFAULT_OPUS_MODEL`,
`ANTHROPIC_DEFAULT_HAIKU_MODEL` set to names you configured, so aliases such as `sonnet` resolve to them instead of
Claude Code's built-in Bedrock defaults.

**Platform-wide, with the hardened agent image (`../agent-image`).** The hardened image has no `sudo`, so Trinity's
`startup.sh` cannot rewrite Claude Code's routing pins at boot; the pins written at build time stay. Build the image
with the gateway:

```
layer/agent-image/build.sh --build-arg EGRESS_PROXY=http://172.28.0.1:3128 \
  --build-arg MODEL_GATEWAY_URL=http://172.28.255.251:8791 --build-arg MODEL_GATEWAY_REGION=us-east-1 --as-latest
```

That pins `ANTHROPIC_BEDROCK_BASE_URL` in `/etc/claude-code/managed-settings.d/60-routing-env.json` and writes
`61-model-gateway.json` with `CLAUDE_CODE_USE_BEDROCK=1`, `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1` and `AWS_REGION` as
policy env (root-owned, 0444). Policy env beats user settings, project settings and the process env, so an agent can
neither repoint the base URL nor switch Bedrock mode off from its own files. The default `EGRESS_NO_PROXY` includes
`172.28.255.251`. Recreate the agents after the rebuild. Without `MODEL_GATEWAY_URL`, a hardened image pins the
Bedrock base URL to "" and any Bedrock env set elsewhere cannot reach the gateway.

**Platform-wide, with a Trinity that has a Bedrock model provider.** Trinity v1.0.5 has no platform setting for agent
env. A Trinity build that reads `TRINITY_MODEL_PROVIDER=bedrock` in the backend env sets the same names on every Claude
Code agent: `TRINITY_BEDROCK_REGION=us-east-1`, `TRINITY_BEDROCK_BASE_URL=http://172.28.255.251:8791`,
`TRINITY_BEDROCK_SKIP_AUTH=true` (and no `TRINITY_BEDROCK_BEARER_TOKEN`). With the stock agent image that is enough;
with the hardened image, build it with `MODEL_GATEWAY_URL` as above, because the build-time pins win.

**The per-agent token.** Put `ANTHROPIC_CUSTOM_HEADERS=X-Determinity-Token: <token>` in that agent's credentials (its
`.env` in Trinity), or `AWS_BEARER_TOKEN_BEDROCK=<token>` (Claude Code then sends `Authorization: Bearer <token>`,
which the gateway reads and drops). Both reach the gateway in Bedrock mode; see the verification. The token identifies
the agent to this gateway only; it is not an AWS credential. Alternatively use `"identity": "source_ip"` with pinned
container addresses (no token), or `token+source_ip` so a copied token is useless from another container.

**Close the other doors.** Leave Trinity's platform Anthropic API key empty (Bedrock mode removes it from agents in
the model-provider build) and keep `api.anthropic.com` and `*.amazonaws.com` off the egress proxy allowlist, so an
agent that leaves Bedrock mode (stock image) has nowhere to go. Firewall v2 already lets agents reach other
containers on the agent bridge, which is how they reach the gateway; the gateway's own egress uses its upstream
network.

## Configuration

`config.json` (`config.example.json`; unknown keys are refused, keys starting with `_` are comments):

| Key | Default | Meaning |
|---|---|---|
| `region` | required | the AWS region requests are signed for |
| `endpoint` | `https://bedrock-runtime.<region>.amazonaws.com` | upstream; a VPC endpoint URL works. `http://` only for loopback or with `allow_plain_http: true` |
| `identity` | `token` | `token`, `source_ip`, `token+source_ip` |
| `models` | required | name in the request path -> Bedrock model id, inference profile id or `arn:aws:bedrock:...` |
| `agents.<name>.models` | required | names from `models` this agent may use, or `["*"]` |
| `agents.<name>.daily_tokens` / `daily_requests` | none | budget per UTC day (`--check` warns when both are unset) |
| `agents.<name>.max_tokens` | `limits.max_tokens` | per-agent ceiling, never above the global one |
| `agents.<name>.sources` | `[]` | container addresses (required for the source-address identities) |
| `limits.max_body_bytes` | 8388608 | request body limit (413 above it) |
| `limits.max_tokens` / `max_tokens_mode` | 32000 / `clamp` | ceiling; `clamp` rewrites the body (and a thinking `budget_tokens` at or above it), `refuse` answers 400 |
| `limits.timeout` | 600 | upstream socket timeout, seconds |
| `limits.unparsed_request_tokens` | null | tokens charged when usage cannot be read; null charges the request's `max_tokens` |
| `limits.refusal_status` | 400 | status for policy refusals, 400 or 403 |
| `guardrail` | none | `{"identifier", "version", "trace"}`: a Bedrock guardrail the gateway applies to every request |
| `audit_body_sha256` | false | record the sha256 of each request body |

Model names: Claude Code puts its own id in the path. A configured key matches either the exact id or the id with its
region prefix (`us.`, `eu.`, `apac.`, `jp.`, `au.`, `ca.`, `us-gov.`, `global.`) and `anthropic.` removed, so
`claude-sonnet-5-5` matches `us.anthropic.claude-sonnet-5-5`. An id that matches no key is refused and audited.

Environment:

| Variable | Default (image) | Meaning |
|---|---|---|
| `MODEL_GATEWAY_BIND` / `MODEL_GATEWAY_PORT` | `127.0.0.1` (`0.0.0.0`) / `8791` | listen address |
| `MODEL_GATEWAY_CONFIG` / `MODEL_GATEWAY_TOKENS` | `/etc/determinity/model-gateway/{config.json,tokens}` | config and token hashes |
| `MODEL_GATEWAY_AWS_AUTH` | `auto` (compose: `file`) | `bearer`, `env`, `file`, or `auto` (that order) |
| `MODEL_GATEWAY_CREDS` | `/etc/determinity/model-gateway/creds` (`/run/determinity-creds`) | holds `aws-credentials` and/or `bedrock-api-key` |
| `AWS_PROFILE` / `AWS_SHARED_CREDENTIALS_FILE` | `default` / `$MODEL_GATEWAY_CREDS/aws-credentials` | the profile read from the credentials file (`aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`) |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | unset | `env` mode (visible to anyone who can `docker inspect`; prefer the file) |
| `AWS_BEARER_TOKEN_BEDROCK` | unset | a Bedrock API key (`bearer` mode, no SigV4); `$MODEL_GATEWAY_CREDS/bedrock-api-key` also works |
| `MODEL_GATEWAY_STRICT_CREDS` | `1` | refuse credential files readable by group or others |
| `MODEL_GATEWAY_STATE` | `/var/lib/determinity/model-gateway/usage.json` | daily usage per agent |
| `MODEL_GATEWAY_AUDIT` | `/var/lib/determinity/model-gateway/audit.jsonl` | hash-chained audit log; `off` disables (`--check` warns) |
| `MODEL_GATEWAY_AUDIT_BODY_SHA256` | `0` | as `audit_body_sha256` |
| `MODEL_GATEWAY_DISABLE` | `/etc/determinity/model-gateway.disable` | kill switch: every request refused while the file exists |
| `DETERMINITY_LIB` | `/usr/local/lib/determinity` (`/opt/determinity/lib`) | where `audit.py` is found |

Credential files are re-read when they change, so rotated temporary credentials apply without a restart. The
signer is `mg_sigv4.py`, checked against 28 cases of AWS's published SigV4 test suite
(`testdata/sigv4_vectors.json`); the event stream codec is `mg_eventstream.py`.

`--check` loads the config and tokens, finds the credential (never printing it) and checks its file mode, and warns
about agents without tokens or budgets and an audit log that is off. Exit 0 clean, 1 on errors.

## Verification with Claude Code

Run on macOS with Claude Code 2.1.337, a throwaway working directory and `HOME` set to an empty temp directory (no
login, no user config), env cleared with `env -i` except `PATH` and:
`CLAUDE_CODE_USE_BEDROCK=1 CLAUDE_CODE_SKIP_BEDROCK_AUTH=1 AWS_REGION=us-east-1 ANTHROPIC_BEDROCK_BASE_URL=http://127.0.0.1:<port>`.
First against a recorder that logged each request, then against this gateway with `--mock-upstream`. The CLI ran without
any login in that `HOME` and printed `ok` from the mock event stream every time it was allowed.

Requests Claude Code sent for `claude -p "say ok"`:

1. `GET /inference-profiles?type=SYSTEM_DEFINED` (user agent `aws-sdk-js/3.936.0`, `api/bedrock`; a Bedrock control-plane
   call). The gateway refuses it with 404 and Claude Code carries on.
2. `POST /model/<id>/invoke-with-response-stream`, one per turn. Headers: `Accept: application/json`,
   `Content-Type: application/json`, `User-Agent: claude-cli/2.1.337 (external, sdk-cli)`, `X-Claude-Code-Session-Id`,
   `X-Stainless-*`, `anthropic-beta`, `anthropic-version: 2023-06-01`, `anthropic-dangerous-direct-browser-access`,
   `x-app: cli`, `Accept-Encoding`, `Content-Length`. **No `Authorization` and no `x-amz-*` header.** Body keys:
   `anthropic_version: bedrock-2023-05-31`, `max_tokens` (128000 for the 5-5 ids, 32000 for the alias default),
   `thinking: {type: adaptive}`, `anthropic_beta`, `messages`, `system`, `tools`, `metadata`, `output_config`.

Model id in the path:

| `--model` | path id | mapped by the example config to |
|---|---|---|
| `claude-sonnet-5-5` | `us.anthropic.claude-sonnet-5-5` | `us.anthropic.claude-sonnet-5-5-v1:0` |
| `claude-opus-5-5` | `us.anthropic.claude-opus-5-5` | `us.anthropic.claude-opus-5-5-v1:0` |
| `sonnet` | `us.anthropic.claude-sonnet-4-5-20250929-v1:0` (colon not percent-encoded) | the ARN entry |
| `haiku` | `us.anthropic.claude-haiku-4-5-20251001-v1:0` | (not in the example: refused) |
| `sonnet` with `ANTHROPIC_DEFAULT_SONNET_MODEL=claude-sonnet-5-5` | `us.anthropic.claude-sonnet-5-5` | `us.anthropic.claude-sonnet-5-5-v1:0` |

Claude Code adds the region prefix (`us.` for us-east-1) and `anthropic.` to a first-party id, and uses its own
built-in Bedrock ids for aliases. The gateway's name matching covers the first case; pin aliases with the
`ANTHROPIC_DEFAULT_*_MODEL` variables or configure the ids Claude Code uses.

Identity: `ANTHROPIC_CUSTOM_HEADERS=X-Determinity-Token: <token>` **is sent in Bedrock mode** (it reached the recorder and
the gateway). `AWS_BEARER_TOKEN_BEDROCK=<token>` with `SKIP_BEDROCK_AUTH` is sent as `Authorization: Bearer <token>` on
each invoke (not on the `inference-profiles` call). Without `SKIP_BEDROCK_AUTH`, Claude Code also probed three models
with `/invoke` and `max_tokens: 1` at start. Source-address identity is the fallback when neither can be set.

Gateway results (mock upstream, audit log verified with `determinity-audit-verify`: "OK: 28 events, chain intact"):

- `--model claude-sonnet-5-5`, `--model sonnet`, the pinned alias, and `--model claude-haiku-5-5` with the token in
  `AWS_BEARER_TOKEN_BEDROCK`: exit 0, output `ok`. Audit: `allow`, upstream 200, `usage_source: stream-metrics`,
  `max_tokens` 64000 clamped from 128000.
- An agent without opus in its list, `--model claude-opus-5-5`: `API Error: 400 determinity model gateway: agent limited-agent may not use model claude-opus-5-5`, exit 1 after 8 attempts in about 13 s, every attempt audited.
- Kill switch file present: `API Error: 400 determinity model gateway: model gateway disabled by the operator (kill switch)`, about 12 s.
- The same refusals as 403 or 401: Claude Code retried about ten times over about three minutes, then printed
  "AWS authentication failed · refresh your AWS credentials ... API Error: 403 determinity model gateway: ..."; a
  `x-should-retry: false` header did not change that. Hence `refusal_status: 400`.
- A 404 on the invoke path makes Claude Code report "The model ... is not available on your bedrock deployment".
- With `HTTP_PROXY`/`HTTPS_PROXY` pointing at a dead proxy and no `NO_PROXY`, Claude Code sent the gateway traffic to the
  proxy and hung; with `NO_PROXY=127.0.0.1` it reached the gateway. Agents behind the egress proxy need the
  gateway address in `NO_PROXY`.
- The Bedrock env given only in `~/.claude/settings.json` (no process env) also worked, which is the mechanism the
  hardened image's managed drop-in relies on (the managed path itself needs root on macOS and was not exercised).

Not verified here: a real Bedrock call (no AWS account on the test host). The SigV4 code passes AWS's published
vectors, and the tests recompute and compare the signature of every forwarded request.

## Tests

`python3 test_model_gateway.py` (SigV4 vectors, event stream, config, model mapping, path allow/refuse, header
stripping, signature recomputed at a fake Bedrock endpoint, session tokens, Bedrock API keys, credential file modes,
`max_tokens` clamp/refuse, body limit, token and request budgets incl. persistence, unparsed usage, upstream errors and
outages, kill switch, identities, streaming delivered before the upstream finishes, mock upstream, audit chain via
`bin/determinity-audit-verify`, no prompt text or token in the audit, broken audit refuses) and
`python3 test_model_gateway_package.py`.

## Limits

- The gateway sees model ids, sizes and token counts, not intent. Whatever an agent can read it can put in a prompt;
  the model provider is an allowed destination by design.
- Budgets are checked before a request and charged after it, so concurrent requests can overshoot a budget by up to
  their combined `max_tokens` plus input.
- `ANTHROPIC_CUSTOM_HEADERS` and `AWS_BEARER_TOKEN_BEDROCK` are not pinned: an agent can change them, but only to a token it
  holds, which is its own.
- With the stock agent image, `CLAUDE_CODE_USE_BEDROCK` is agent-settable; switching it off reaches only the Anthropic
  API, which must then be blocked (no platform key, not on the proxy allowlist). The hardened image pins it.
- Instance-profile / ECS task-role credentials are not read; use a credentials file (rotated by your tooling), a
  long-lived key pair limited to `bedrock:InvokeModel*` on the configured models, or a Bedrock API key.
- The audit file lives in a Docker volume (`/var/lib/docker/volumes/determinity-model-gateway-state/_data`); the shipper
  must be able to read it (see `../audit`).

## Undo

- Stop model traffic: `touch /etc/determinity/model-gateway.disable` (or `determinity-panic`); remove the file to resume.
- Stop the gateway: `docker compose -f layer/model-gateway/docker-compose.model-gateway.yml down`.
- Remove: also `docker volume rm determinity-model-gateway-creds determinity-model-gateway-state` (ship the audit log first).
- Rotate the AWS credential: write the new one with `gateway-secret ... put aws-credentials`; it applies on the next request.
  Agents never held it.
- Revoke an agent: delete its line from `tokens` (and its `agents` entry) and restart.
- Agents back to the Anthropic API: rebuild the agent image without `MODEL_GATEWAY_URL` and recreate them.
