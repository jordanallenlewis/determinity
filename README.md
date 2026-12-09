<!-- Image paths assume docs/assets/. [TK: ...] marks what is filled in before it ships. -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/determinity-addon-hero-dark.png">
    <img src="docs/assets/determinity-addon-hero-light.png" alt="Determinity around stock Trinity v1.1.0-rc1: in front of the web UI, a sign-in gate for Caddy and TinyAuth, which you set up by hand from example files; Trinity's web UI, backend, scheduler, MCP server and agent containers in the middle; on the host, a gateway that starts only with --enable, plus a GitHub broker and a review signer with a merge gate that are installed by hand; below, an IPv4 network filter for the agent network that is installed but loaded only with --load-firewall (outbound is open by default), ops timers that start only with --enable, and a compose override; a note says the hardening layers (hardened agent image, model gateway, egress proxy, firewall v2) are optional files you enable." width="100%">
  </picture>
</p>

# Determinity

**A deterministic control layer for Trinity: hard limits for AI agents, enforced in code that runs outside the agent containers.**

A deterministic control layer for a self-hosted Trinity: an approval gateway for agent actions, a reverse-proxy sign-in gate, an agent firewall, ops timers and a compose override. It installs on an unmodified Trinity and changes none of Trinity's own files or images.

Targets `abilityai/trinity` v1.1.0-rc1 (see `release.json`). With the image pins in use (pin mode: no `TRINITY_<SVC>_IMAGE` set), the installer refuses any `TRINITY_IMAGE_TAG` other than `v1.1.0-rc1` (or `1.1.0-rc1`), including `latest` (upstream's `.env.example` default), an empty value, a missing line and a missing or unreadable `.env`; `--force` does not pass it. With all four `TRINITY_<SVC>_IMAGE` set (override mode) the variables choose the images and the version gate does not cover them; the installer and `determinity-addon-check` say so. Status: 0.4.0; enterprise hardening (below) in progress. Changes per release: `CHANGELOG.md`.

**One-way for the database.** The first `determinity-trinity up -d` after install runs the backend at the v1.1.0-rc1 pin, and that backend migrates the database at boot. A v1.0.x backend cannot start on the migrated database, so uninstalling the add-on does not take a box back to v1.0.x. Take a database backup before that first `up -d` (`layer/ops/README.md`, "Before the first up -d"); a rollback restores it.

## Install

```
git clone https://github.com/jordanallenlewis/determinity && cd determinity
./install.sh --trinity-dir /srv/trinity --dry-run
sudo ./install.sh --trinity-dir /srv/trinity
```

The install puts the gateway, the egress proxy and the ops timers in place but does not start them. Run it with `--enable` once you have set their credentials: that enables and starts them.

Check it later with `determinity-addon-check`. Remove it with `sudo ./install.sh --uninstall`.

The uninstall does not unload firewall v2. If you turned it on, first run `sudo systemctl disable --now determinity-firewall`, `sudo determinity-firewall unpanic` and `sudo determinity-firewall remove`. It also leaves the network filter (`agents.nft`) loaded if you loaded it by hand rather than with `--load-firewall`; remove it with `sudo nft delete table inet determinity_agents`.

Exit codes: 0 done (or a clean dry run); 2 usage error or refused (unknown component, not a stock Trinity
directory, unsupported or unreadable `TRINITY_IMAGE_TAG` in pin mode, a partial set of image variables); 3 collisions with an older layer, in a dry run and a real run
(a real run writes nothing). `--force` overrides collisions only, never the version check.

Docs: [`docs/`](docs/) (start with [`docs/threat-model.md`](docs/threat-model.md) and [`docs/control-matrix.md`](docs/control-matrix.md)). Issues: [github.com/jordanallenlewis/determinity/issues](https://github.com/jordanallenlewis/determinity/issues). License: Apache-2.0.

## Enterprise hardening

Layers for running agents under a security review. Each installs as files only; you enable it. Start with
`docs/threat-model.md` (attacker: a prompt-injected agent with code execution in its container) and
`docs/control-matrix.md` (each control, its evidence command and its test).

| Piece | What it does | Where |
|---|---|---|
| Gateway v2 | the only holder of agent credentials: named http and exec (CLI) actions, response redaction, SQL policy, prechecks, approvals answered by a person other than the gateway or the agent (optionally two), data classes, per-agent identity and rate limits; runs as a non-root container; `bin/gw` client | `layer/gateway/` |
| Hardened agent image | overlay of Trinity's agent base image without sudo or setuid binaries; a self-test refuses to start an image that has them; tools baked in at build time | `layer/agent-image/` |
| Model gateway | Claude Code on Amazon Bedrock with no AWS credential in agents: only the two invoke paths, per-agent token, model allow-list and mapping, pinned region, SigV4 by the gateway, `max_tokens` ceiling, daily token budgets, kill switch, streamed answers, one audit event per request without prompt content; `--mock-upstream` | `layer/model-gateway/` |
| Egress proxy | HTTP CONNECT/forward proxy with a per-client FQDN allowlist; IP literals and private resolution refused; every request logged | `layer/egress-proxy/` |
| Firewall v2 | default-deny for the agent bridge: only DNS, the gateway, the proxy and listed `ALLOW_TCP` pairs; IPv6 dropped; nft or iptables | `layer/firewall/` |
| Audit | one hash-chained, fsynced JSON event log for gateway, proxy, model gateway and panic; `determinity-audit-verify`; Vector/Alloy shipping examples | `lib/audit.py`, `layer/audit/` |
| Live check | `determinity-addon-check --live [--json]`: firewall loaded, gateway healthy, timers fresh, no sudo in agents, egress canary blocked; non-zero for alerting | `determinity-addon-check` |
| Attest | `determinity-attest`: proves each control in the matrix against the running install (probes inside agents via `docker exec -u developer`, read-only, no secret values; platform probes for SSO header forgery, audit chains, backups, panic); pass/fail/gap/skip per control id (gap: a control declared not installed on this host, still failing the run), JSON and Markdown reports, one hash-chained audit event per run, `--notify-cmd`; cron-friendly | `bin/`, `layer/attest/` |
| Panic | `determinity-panic`: every kill switch, firewall panic layer, Trinity emergency stop; `--undo` | `bin/`, `docs/runbooks/panic.md` |
| Bypass attempts | five scripted attempts that must be refused, offline in CI and live on a host | `tests/bypass/` |

Order that works: build the image (`layer/agent-image/build.sh --build-arg EGRESS_PROXY=http://172.28.0.1:3128`),
start the gateway (`layer/gateway/docker-compose.gateway.yml`, after `gateway.py --check`), the model gateway
(`layer/model-gateway/docker-compose.model-gateway.yml`, after `--check`; build the image with `MODEL_GATEWAY_URL`) and the proxy, `determinity-firewall apply --dry-run` then `apply`, set `GATEWAY_AUDIT` and ship
the audit files, then alert on `determinity-addon-check --live`, schedule `determinity-attest` (`layer/attest/`) and keep its reports
and `tests/bypass/run-bypass.sh` output as evidence.

## upstream-preview (optional)

`upstream-preview/` builds stock Trinity v1.0.5 plus a short list of patches, one per upstream contribution
(drafts, sent, or merged upstream but not yet released), as local images. Nothing is branded. A patch is
deleted once upstream releases it. See `upstream-preview/README.md`.

## What was tested

CI runs the `test` job on pull requests and on pushes to main. It passed on main at `06cf161`, the commit tagged 0.3.0 and the one the VM run below used.

`[TK: VM run result]`

## What it does not do

These describe the default install. The optional hardening layers above change some of them, and each says how.

- **By default it starts no services.** The install puts the gateway, the egress proxy and the ops timers in place but does not enable them, so until you install with `--enable` no gateway answers agents and no timer runs.
- **By default it is not a sandbox.** Agents run Trinity's own agent image, and inside their container the agent user has passwordless `sudo`. The add-on's services run outside the agent containers. The optional hardened agent image removes `sudo` and setuid binaries, and its self-test refuses to start an image that has them.
- **By default it does not filter agent traffic.** The install puts the network filter (`agents.nft`) in place but does not load it; `--load-firewall`, or loading it by hand, turns it on. Once loaded, it drops private and link-local ranges; it is not an outbound allow-list. With the optional egress proxy and firewall v2 enabled, the agent bridge is default-deny: traffic leaving the bridge goes only to the proxy's per-client allowlist, the gateway, DNS on port 53 and any `ALLOW_TCP` pairs you list. Agents can still reach other containers on the bridge, ping the host and reach the host ports listed in `host_ports` (`layer/firewall/README.md`).
- **The network filter covers IPv4 only.** Firewall v2 also drops IPv6 on the agent bridge.
- **It does not follow new releases.** In pin mode the installer refuses a Trinity version it was not tested against; in override mode the image variables choose the version (see the top of this README).
- **It changes Trinity's interface in one place only.** The `ui-mark` component (in the default set) adds a small "with Determinity" and the Determinity mark under "Trinity" in the top bar. Trinity's own name, logo and colours stay as they are, and the stock frontend image is not changed (`layer/ui-mark/README.md`).
- **It is single-server.** It was built for one host (`docs/threat-model.md`).

## The old fork

Before this repository there was a fork of Trinity, [`jordanallenlewis/trinity`](https://github.com/jordanallenlewis/trinity), that carried the same layer together with changes to Trinity's interface. The fork is retired: it has no further releases and will be archived. This repository installs on stock Trinity images and is where Determinity continues. Interface changes go to upstream Trinity as pull requests.

## Credit

Trinity is by [Ability AI](https://github.com/abilityai/trinity). Determinity is independent and not affiliated with or endorsed by Ability AI. Powered by Trinity.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
