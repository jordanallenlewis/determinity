# egress-proxy: per-client FQDN allowlist for agent traffic

## What it does

`egress_proxy.py` (Python, standard library) is an HTTP proxy for agent containers: `CONNECT host:port` tunnels for
HTTPS, and absolute-form `http://` requests for plain HTTP. With firewall v2 (`../firewall`, default-deny) it is the
only way an agent reaches the internet. Each request is decided from:

- **client**: the source address, matched against each `clients` entry's `sources` CIDRs; the longest prefix wins and
  only that entry's rules apply (no merging). An unknown client is refused.
- **host**: must match one of the entry's `allow` patterns, exactly (`api.example.com`) or by suffix
  (`*.example.com` matches `a.example.com` and `a.b.example.com`, not `example.com`). A wildcard over a top-level
  domain (`*.com`) is rejected at load time. IP literals, and numeric hosts that resolvers read as addresses
  (`2130706433`, `0x7f.1`), are refused unless that address or a CIDR containing it is listed.
- **port**: must be in the entry's `ports` (default `[443]`).
- **resolution**: with `block_private_destinations` (default `true`), a name resolving to a private, loopback,
  link-local (cloud metadata), CGNAT, multicast or reserved address is refused unless it matches `private_ok`. The
  proxy connects to the address it checked and never resolves twice, so DNS rebinding between check and connect
  does not work.

Every request is logged to stdout (journald) as one JSON line: `ts, client, client_name, method, host, port,
decision, reason`. With `audit_log` set, each decision is also appended to a hash-chained audit file
(`lib/audit.py`, `../audit`). Kill switch: `/etc/determinity/egress-proxy.disable` refuses everything (503), checked on
every request. `SIGHUP` (`systemctl reload`) reloads the config; a bad config is reported and the old one kept.

## Observe mode: build the allowlist from real traffic

Set `"mode": "observe"` to roll out without breaking agents. Each request the allowlist would refuse is logged with
decision `observe` and the reason (`would refuse: ...`), then let through. Private destinations (when
`block_private_destinations` is on), the kill switch and malformed requests are still refused. After a few days:

```
egress_proxy.py --report /var/log/determinity/egress-proxy.jsonl   # per client: hosts, counts, suggest_allow
```

Add the `suggest_allow` entries you accept to the config, set `"mode": "enforce"` (or remove the key), and reload.
Then apply the firewall so traffic cannot skip the proxy.

## Why

The gateway removes credentials from agents, but an agent with open internet egress can still send what it reads
anywhere, fetch tools, or be steered by a page it loads. Default-deny plus a name allowlist limits it to the
model endpoint and the hosts it needs, and logs each attempt, allowed or not, with the agent it came from.

## How to enable

1. `install.sh` installs `/usr/local/sbin/determinity-egress-proxy`, the unit, `/etc/determinity/egress-proxy/config.json`
   (from `config.example.json`) and `config.schema.json`.
2. Edit the config: the hosts your agents need (the model API, your Git host, package registries you allow).
   Validate: `determinity-egress-proxy --check`. Try a decision: `determinity-egress-proxy --decide 172.28.0.10 api.example.com 443`.
3. Start: `sudo systemctl enable --now determinity-egress-proxy` (listens on `172.28.0.1:3128`, the agent bridge).
4. Point agents at it: build the hardened image with `--build-arg EGRESS_PROXY=http://172.28.0.1:3128`
   (`../agent-image`), which sets `HTTP(S)_PROXY`/`NO_PROXY` and pins Claude Code's routing to the proxy.
5. Turn on default-deny: `../firewall` v2 with `host_ports` including 3128.
6. Check from an agent: `curl -sS -m 5 https://<allowed-host>/` works; `curl -sS -m 5 https://example.net/`
   fails with `403` from the proxy; `curl --noproxy '*' -m 5 https://<allowed-host>/` times out (firewall).

## Configuration

See `config.schema.json`; `validate_config()` enforces the same rules plus pattern syntax.

| Key | Default | Meaning |
|---|---|---|
| `listen` | (required) | `{"host": "172.28.0.1", "port": 3128}` |
| `clients` | (required) | list of `{name, sources, allow, ports, private_ok}` |
| `audit_log` | none | hash-chained audit file, e.g. `/var/lib/determinity/egress-proxy/audit.jsonl` |
| `block_private_destinations` | `true` | refuse names that resolve to non-public addresses |
| `connect_timeout` / `idle_timeout` | `10` / `300` | seconds |
| `max_connections` | `256` | concurrent connections; more are refused with 503 |
| `disable_file` | `/etc/determinity/egress-proxy.disable` | kill switch path |

Per-agent entries need a stable agent address: Docker assigns agent addresses on the bridge dynamically. Without
one, use a single bridge-wide entry and keep per-agent differences in the gateway's ACL.

## Limits

- It sees host names, not content: TLS is tunnelled, not decrypted. A CONNECT tunnel must open with a TLS
  ClientHello whose SNI is the CONNECT host, so a tunnel for an allowed name on a shared CDN address cannot carry a
  session for another site there; anything else over CONNECT (plain TCP, SSH, a ClientHello without SNI, or with
  Encrypted Client Hello's outer name) is refused. An allowed host that relays arbitrary data (a paste site, a
  generic object store) is still an exfiltration path; keep such hosts off the list.
- A tool that ignores `HTTPS_PROXY` simply fails (the firewall drops direct connections); that is the intent.

## Undo

`sudo systemctl disable --now determinity-egress-proxy` (with firewall v2 still loaded, agents then have no internet
at all; remove the firewall first if that is not what you want).
