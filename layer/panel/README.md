# determinity-panel: Determinity's page in Trinity

Trinity (with its add-on surface) shows a **Determinity** item in the top bar for admins, and an
**Add-ons** tab in Settings. Trinity draws the page. This service only answers JSON with data blocks: kpi, table,
timeline, chart and markdown. No add-on code runs in the browser.

| Page section | Source on the host |
|---|---|
| Overview | latest attestation, kill switch files, egress mode, panic.json, pending settings |
| Attestation | `attest-*.json` reports: latest probes (failures first), results per run, history |
| Gateway | actions.json, acl.json, last 50 gateway audit events |
| Egress | egress-proxy config (mode, allowlist), off-list destinations from its audit log |
| Agent images | agents, images and profiles from the latest attestation |

Settings: gateway write actions (on/off, the gateway kill switch), egress mode (enforce/observe), attestation
interval, and the navbar subtitle (needs a Trinity with the nav-subtitle setting). Actions: run an attestation now,
panic, and lift panic. Trinity makes the operator type `panic` or `undo` before it sends the panic actions.

## Trinity's add-on framework (manifest v2)

The packaged `addon-manifest.json` is manifest version 2. On a Trinity with the add-on framework, an admin approves
it in Settings › Add-ons. Approval lists every capability below, and nothing in this section runs until then:

| Capability | What the panel does | Endpoint or call |
|---|---|---|
| health | the controls as checks; `compliance` from the latest attestation (pass / fail / unknown) | `GET /health` |
| events (`audit.recorded`) | checks Trinity's signature (`X-Trinity-Signature`, a key derived from the shared token, 5-minute window), drops repeated deliveries, and appends each event to the hash-chained `panel-audit.jsonl` | `POST /events` |
| policy hook `agent.start` (fail closed) | allows an agent start when its image matches an image profile, denies it otherwise (`mode: observe` annotates instead). No profile file on the host: allowed and annotated `unchecked` | `POST /hooks/agent-start` |
| reports | publishes each new attestation onto every attested agent as `attestation.summary`, once per report | `POST /api/addon-api/v1/reports` on `DP_TRINITY_URL` |
| platform `emergency_stop` | panic also asks Trinity to pause schedules and stop agents. The host-side panic runs either way | `POST /api/addon-api/v1/emergency-stop` |
| agent panel | one agent's probes on its page in Trinity | `GET /agent-panels/attestation` |

The image profiles live in `/etc/determinity/agent-image/profiles.json` (`DP_IMAGE_PROFILES`):

```json
{"mode": "enforce", "allowed": [{"name": "hardened", "image": "trinity-agent-determinity:*"}]}
```

`image` is a glob on the image reference. The tag in the last hardened build record (`layer/agent-image/build.sh
--record /etc/determinity/agent-image/build-record.json`) is allowed too.

`determinity-panel-apply --init` picks the manifest version by asking the Trinity at `--trinity-url`. It sends an
unauthenticated GET to `/api/addon-api/v1/whoami`, the framework's own add-on API. If Trinity refuses with the
framework's words (401 `add-on credentials required`), the add-on framework is there and init writes v2. In every
other case it writes v1: a 404 (only the add-on surface, which refuses version 2), any other answer, or no answer.
No version string is guessed, and no secret is sent. The first line init prints names the version and the reason.
`--manifest-version 1|2` overrides the detection. The rootless manifest leaves out the emergency stop, because
panic is unavailable there.

## How a change travels

1. Trinity's backend checks the admin and the value against the manifest schema, and records an audit event (keys
   only). Then it calls the panel with the bearer token from `addons.d/determinity.token`.
2. The panel container (uid 10003, read-only root filesystem, no capabilities) checks the token and the value
   again. It writes `desired.json` and a request file under `/var/lib/determinity-panel`, and appends to its
   hash-chained `panel-audit.jsonl`. It changes nothing else: `/etc/determinity` is mounted read-only.
3. `determinity-panel-apply.path` sees the request. `determinity-panel-apply` (root, on the host) applies it:
   - touches or removes `gateway.disable`;
   - sets `mode` in the egress-proxy config and reloads the proxy;
   - writes a timer drop-in for the attestation;
   - PUTs the subtitle to Trinity;
   - runs `determinity-panic`.
   It writes `applied.json` and appends to `/var/lib/determinity-addon/panel-apply-audit.jsonl`. A panic request
   is handled before any other request that is waiting.

## Install

```sh
sudo ./install.sh --trinity-dir <trinity dir> --components panel --enable   # applier, units, panel files
sudo determinity-panel-apply --init       # state dir, token (+ Trinity's copy), manifest, read ACLs
# optional, for the navbar subtitle: an admin key for Trinity
sudo install -m 0600 /dev/stdin /etc/determinity/panel/trinity-token <<< "<admin API key>"
cd <trinity dir>
DETERMINITY_REPO=<this checkout> docker compose -f docker-compose.yml [-f docker-compose.prod.yml] \
  -f /usr/local/lib/determinity/panel/docker-compose.determinity-panel.yml up -d --build backend determinity-panel
```

The compose file adds the backend to one internal network (`determinity-addons`) shared only with the panel. It
also mounts `/etc/trinity/addons.d` read-only into the backend and sets `TRINITY_ADDONS_DIR`. Agents never join
that network. If the attestation runs as a different user, set `DETERMINITY_ATTEST_DIR` to its report directory.
If the gateway runs as a container, point `DP_GATEWAY_AUDIT` at a readable copy of its audit log.

The read grants (`setfacl`) cover only the files the panel shows. Tokens and credentials under `/etc/determinity`
stay root-only, even though the directory is mounted.

## Install without root (rootless profile)

For a host where you have no root and no systemd (a managed host, a shared VM): everything is owned by your user,
and the applier is an entry in your own crontab. You need the docker group (to run the container) and nothing else.

```sh
layer/panel/determinity-panel-apply --init --rootless --base ~/.local/share/determinity-panel \
  --attest-cmd "<command that runs one attestation as you>" --reader-group docker \
  --trinity-token-file <file with a Trinity admin key>      # optional: for the navbar subtitle
docker build -f layer/panel/Dockerfile -t determinity-panel:local .
```

Then add `docker-compose.determinity-panel.rootless.yml` to Trinity's compose files (its header lists the variables).
`--init --rootless` writes, with these modes:

| Path under `--base` | Mode | What |
|---|---|---|
| `.`, `state/`, `state/requests/` | 0700 | yours only |
| `token` | 0600 | the panel's bearer token (the panel container runs as your uid) |
| `addons.d/` | 0750, group `--reader-group` | mount it read-only into Trinity's backend as `TRINITY_ADDONS_DIR` |
| `addons.d/determinity.json`, `addons.d/determinity.token` | 0640, same group | the rootless manifest and Trinity's copy of the token |
| `state/profile.json` | 0600 | the profile: attestation command, Trinity URL, admin key file, what is unavailable |

It also adds one line to your crontab, inside a marked block (lines outside it are never touched): the applier,
every minute. Running `--init --rootless` again keeps the token and the line. `--no-cron` skips the crontab.

What the rootless profile does, and what it refuses:

| Setting or action | Rootless | How, or why not |
|---|---|---|
| Attest every (minutes) | yes | an entry in the marked crontab block. Cron must be able to run it evenly: 15, 20, 30, 60, 120, 180, 240, 360, 480, 720 or 1440; other values are refused (422). The value shown is what runs (below) |
| Navbar subtitle | yes | PUT to Trinity with the admin key file |
| Run attestation now | yes, with `--attest-cmd` | started in the background; without `--attest-cmd` it is absent from the manifest and refused |
| Gateway write actions | no | needs root: the kill switch is a root-owned file under `/etc/determinity` |
| Egress mode | no | needs root: the egress-proxy config is root-owned and the proxy reloads through systemd |
| Panic, Lift panic | no | needs root: kill switches, the host firewall block, stopping agents and schedules |

**The schedule shown is the one that runs.** On every run (every minute, quietly) the applier reads your crontab
and writes `state/schedule.json`: the managed attestation entry, and every line outside the block that runs the
`--attest-cmd` (or `determinity-attest`). Settings shows that interval and says in its note where it comes from;
Health judges freshness against it. A line outside the block that already runs the attestation (an older nightly
job, say) is never edited, so saving an interval is refused while it exists (409 from the panel, refused again by
the applier), because the attestation would run twice. To let the panel own it, run
`determinity-panel-apply --init --rootless ... --adopt-attest-cron` once: it removes those lines from outside the
block and puts one managed entry in their place, at the interval already applied or else the adopted line's
(`45 5 * * *` becomes daily, `7 0 * * *`). Running it again changes nothing.

Settings for components that are not on this host read **not installed** (Gateway write actions when there is no
gateway catalogue or ACL; Egress mode when there is no egress-proxy config), never `on` or `enforce`. `not
installed` is in the manifest's enum only so Trinity can show it; the panel and the applier refuse it as a value.

Refused items fail closed at every layer: the manifest shows the two settings read-only (Trinity refuses a write
with 422) and leaves the panic actions out; the panel answers 409 with the reason if anything asks anyway; the
applier refuses them and records the refusal in `applied.json` and `apply-audit.jsonl`; Overview lists them
under "Not available in this install". The panel is rootless if either `DP_PROFILE=rootless` or
`state/profile.json` says so, and `profile.json` can add unavailable items but never remove a root-only one.

Remove: delete the marked block from your crontab, `docker compose ... rm -sf determinity-panel`, drop the compose
file, then delete the `--base` directory.

## Check

```sh
docker exec determinity-panel python3 -I -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8790/healthz').read())"
DP_ETC=/etc/determinity DP_ATTEST_DIR=... python3 layer/panel/determinity_panel.py --print-panel overview
python3 layer/panel/test_panel.py
```

## Remove

`docker compose ... rm -sf determinity-panel`, then delete `/etc/trinity/addons.d/determinity.*`. Trinity drops the
page on its next manifest read. Then `systemctl disable --now determinity-panel-apply.path`.
