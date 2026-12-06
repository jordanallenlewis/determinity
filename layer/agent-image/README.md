# agent-image: hardened Trinity agent image (no sudo)

## What it does

`Dockerfile` is an overlay `FROM ghcr.io/abilityai/trinity-agent-base:<tag>` (default: the tested tag in
`release.json`). Trinity's own image is not changed; the result is a new image beside it. The overlay:

- removes `sudo`: the package, `/etc/sudoers` and `/etc/sudoers.d` (where the upstream `developer ALL=(ALL)
  NOPASSWD:ALL` line lives), and `developer`'s membership of group `sudo`;
- clears every setuid/setgid bit on the root filesystem (`su`, `passwd`, `mount`, ...);
- keeps user `developer` (uid 1000), which Trinity's agent server runs as;
- bakes tools in at build time (`EXTRA_APT_PACKAGES`, `EXTRA_PIP_PACKAGES` installed root-owned and system-wide,
  optional `KUBECTL_VERSION` checked against its published sha256);
- offers build profiles for common tool sets: `--profile browser` (the shared libraries headless Chrome needs, for puppeteer or playwright) and `--profile k8s` (a root-owned, checksum-verified kubectl). Profiles add to the default packages, never replace them, and are recorded in the `io.determinity.profiles` label.
- writes, at build time, the two root-owned files Trinity's `startup.sh` writes with `sudo` at boot: the
  guardrails runtime config (the image baseline) and Claude Code's routing pins (set to `EGRESS_PROXY`), and
  sets `HTTP(S)_PROXY` / `NO_PROXY` for every other tool;
- with `MODEL_GATEWAY_URL` and `MODEL_GATEWAY_REGION`: pins Claude Code's Bedrock base URL to the model gateway in
  the same routing drop-in and writes a second root-owned drop-in (`61-model-gateway.json`) that turns Bedrock
  mode on as policy env (`../model-gateway`), so agents run on Bedrock with no AWS credential and cannot switch
  back to another endpoint from their own settings;
- adds `determinity-selftest`, run by the entrypoint before Trinity's `/app/startup.sh`. It exits non-zero if the
  uid is 0 or `sudo -n true` succeeds, and the container stops (exit 78) instead of starting the agent. The build
  runs it in `--strict` mode (also no setuid files) and fails if it fails.

## Why

Every control inside an agent container (Trinity's guardrail hooks, skill gate, read-only guards, anything a team
adds) is advisory while the agent's user has passwordless root: one `sudo` edits or deletes the control. The
upstream base image grants `NOPASSWD:ALL` so that `startup.sh` can write two policy files and start `sshd`.
This overlay does that work at build time instead and takes root away.

## Build

```
./build.sh                                # trinity-agent-base:v1.1.0-rc1-determinity, prints the image id
./build.sh --as-latest                    # also tag it trinity-agent-base:latest (see below)
./build.sh --build-arg EGRESS_PROXY=http://172.28.0.1:3128 \
           --build-arg EXTRA_PIP_PACKAGES="requests==2.32.3" --build-arg KUBECTL_VERSION=v1.31.4
./build.sh --build-arg EGRESS_PROXY=http://172.28.0.1:3128 \
           --build-arg MODEL_GATEWAY_URL=http://172.28.255.251:8791 --build-arg MODEL_GATEWAY_REGION=us-east-1
./build.sh --push registry.example.com/agents/trinity-agent-base --record build-record.json
./build.sh --dry-run                      # print the docker commands only
```

`build.sh` refuses a base tag that is not in `release.json` `supported_upstream_tags` unless `--force` (the same
contract as `install.sh`). After the build it runs the self-test (`--strict`) and a "no sudo binary, no sudoers"
check inside the new image, prints the local image id (`sha256:...`) and, with `--push`, the registry digest. Run
agents by digest where you can (`image@sha256:...`).

## Point Trinity at the image

Trinity v1.0.5 creates every agent from the local reference `trinity-agent-base:latest` (hard-coded in
`services/agent_service/lifecycle.py` and `crud.py`; templates may name another image with `base_image`, which
must match the admin setting `base_image_allowlist`, default `trinity-agent-base:*`). Two ways:

1. **Retag (all agents).** `./build.sh --as-latest`. The previous `:latest` is kept as
   `trinity-agent-base:stock-<id12>`. Trinity's image is unchanged in the registry; only the local tag moves.
   Existing agents pick it up when they are recreated (Trinity's fleet image check flags them as stale).
   Hosted-mode `scripts/deploy/start.sh` re-pulls and re-tags `:latest` on every start: re-run
   `./build.sh --as-latest` after each start or upgrade. `determinity-addon-check --live` alerts when a running
   agent still has sudo.
2. **Per template.** Set `base_image: trinity-agent-base:v1.1.0-rc1-determinity` in an agent's `template.yaml`. The
   default allowlist already admits it.

## Runtime settings

Trinity already runs agents with `cap_drop: ALL` (plus a few caps back), AppArmor and a `noexec,nosuid` `/tmp`.
It does not set `no-new-privileges` or a read-only root, and a compose override cannot reach containers the
backend creates. `runtime-override.example.yml` shows the full set for containers you run yourself;
`daemon.json.example` adds `no-new-privileges` host-wide (merge the key into `/etc/docker/daemon.json`, then
restart Docker). Caveat: host-wide applies to every container; images that switch user with `gosu`/`su-exec`
still work (they drop privileges), anything that needs a setuid binary to gain them does not.

### What Trinity needs writable

With a read-only root, these must be mounted writable (Trinity mounts the first two itself):

| Path | Why |
|---|---|
| `/home/developer` | named volume: workspace, `~/.claude`, `pip --user` installs at boot, `TMPDIR=~/.tmp` |
| `/tmp` | tmpfs (`noexec,nosuid`) |
| `/var/lib/trinity` | subscription-token hot-reload override |
| `/workspace`, `/data`, `/logs` | created by the base image for the agent |
| `/shared`, `/public` | shared-folder and public volumes, when used |

Not needed with this image: `/opt/trinity/guardrails-runtime.json` and
`/etc/claude-code/managed-settings.d/60-routing-env.json` (written at build time), `/var/run/sshd` (SSH is off).

## Trade-offs

- **No runtime installs.** `apt-get`, `sudo pip install` and anything else needing root fail. Bake tools in with
  the build args and rebuild. `pip install --user` and `npm install` into the home volume still work.
- **No agent SSH.** `ENABLE_SSH=true` makes `startup.sh` try `sudo sshd`; that fails and the agent runs without
  SSH. Use Trinity's terminal and API instead.
- **Per-agent guardrail overrides** (`AGENT_GUARDRAILS`) no longer apply: the image baseline is used for every
  agent. Change the baseline by rebuilding.
- **Proxy and routing pins are build-time.** A proxy set later on the container reaches `git`/`curl` but not
  Claude Code (its pins stay the build values). Rebuild with `EGRESS_PROXY` and recreate agents.
- **Re-tag after upstream starts** (option 1 above).

## Undo

- Per template: remove `base_image` from `template.yaml` and recreate the agent.
- Retag: `docker tag trinity-agent-base:stock-<id12> trinity-agent-base:latest` (or re-run Trinity's start
  script, which re-pulls it), then recreate agents.
- Remove: `docker rmi trinity-agent-base:v1.1.0-rc1-determinity`.

## Tests

`python3 test_agent_image.py`: static checks on the Dockerfile (no `sudo` installed, no `NOPASSWD` rule written,
sudo purged, self-test wired into the build and the entrypoint), the self-test's logic with fake `id`/`sudo`/`find`,
the entrypoint's refusal, and `build.sh`'s tag contract with a fake `docker`. The image itself is built and
checked by `build.sh` on a host with Docker.
