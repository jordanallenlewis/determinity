# determinity-panel: Determinity's page in Trinity

Trinity (with its add-on surface, manifest v1) shows a **Determinity** item in the top bar for admins, and an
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

## Check

```sh
docker exec determinity-panel python3 -I -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8790/healthz').read())"
DP_ETC=/etc/determinity DP_ATTEST_DIR=... python3 layer/panel/determinity_panel.py --print-panel overview
python3 layer/panel/test_panel.py
```

## Remove

`docker compose ... rm -sf determinity-panel`, then delete `/etc/trinity/addons.d/determinity.*`. Trinity drops the
page on its next manifest read. Then `systemctl disable --now determinity-panel-apply.path`.
