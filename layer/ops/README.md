# ops: boring babysitters for a fleet of agents

Three small, deterministic scripts that watch a Trinity instance through its REST API.
They are concept scripts: short enough to read in one sitting, generic, and meant as a
starting point you adapt. Python 3.11+ standard library only.

| Piece | Folder | Job | Timer |
|---|---|---|---|
| caretaker | `caretaker/` | Health loop: stopped agents, stuck executions, failed schedules | 5 min |
| ops-desk | `ops-desk/` | Triage of the operator queue by simple rules | 15 min |
| capguard | `capguard/` | Pauses non-essential schedules when usage nears a weekly budget | 10 min |

## Why

A fleet of agents produces routine trouble all day: an agent that stopped, a run that hung,
an alert nobody needs, a bill creeping toward a limit. Asking a model to babysit that costs
money, gives different answers on different days, and can fail in the same way as the
thing it watches. These scripts use no model. The same input gives the same output, every
action is on a short allowlist and is reversible, and every decision is written down.
Humans then see only what needs them: findings the scripts cannot safely handle, and
queue items that need a person's judgement.

## Shared rules

- Dry-run is the default. Nothing changes until the config file says `"act": true`.
  `--dry-run` on the command line forces it off again.
- Fail closed. A missing token, an unreachable API, or a bad config exits non-zero and
  changes nothing.
- Kill switch. `touch /etc/determinity/<piece>.disable` makes a run a no-op, in both the
  systemd unit (`ConditionPathExists=!`) and the script.
- The token is read from a file (`TRINITY_TOKEN_FILE`), never from the command line. Under
  systemd it is a root-only file passed in with `LoadCredential=`.
- Only real endpoints are used; each script cites the router file and line. Where Trinity
  has no endpoint for something, the README of that piece says so.
- Each piece logs to stdout (journald) and keeps its state under
  `/var/lib/determinity/<piece>/`.

## Common settings

| Variable | Default | Meaning |
|---|---|---|
| `TRINITY_URL` | `http://127.0.0.1:8000` | Base URL of the Trinity backend |
| `TRINITY_TOKEN_FILE` | `$CREDENTIALS_DIRECTORY/trinity-token`, else `/etc/determinity/<piece>/token` | File holding the API key |

## Tests

Each folder has an offline `test_*.py` (no network, no Trinity needed):

    python3 caretaker/test_caretaker.py
    python3 ops-desk/test_ops_desk.py
    python3 capguard/test_capguard.py

## Moving from an older hs-* layer

An older layer of the same kind (systemd units named `hs-*`, configuration under
`/etc/homeserver/`, nft tables named `homeserver*`) runs the same jobs against the same
Trinity, and its gateway may already hold the add-on's ports. Moving over is a cut-over,
not side by side: two caretakers or two ops desks would act on the same agents and queue
twice.

1. `./install.sh --trinity-dir DIR --dry-run` lists what it finds as
   `collision: <kind> <name>`: `hs-*` units in every systemd unit path (`/etc/systemd/system`,
   `/usr/local/lib/systemd/system`, `/lib/systemd/system`, `/usr/lib/systemd/system`,
   `/run/systemd/system`), `hs-*` cron jobs (`/etc/cron.d/hs-*`, `hs-` lines in `/etc/crontab` and
   `/var/spool/cron/crontabs/*`), `hs-*` commands and an older `trinity` compose wrapper in
   `/usr/local/sbin`, `/etc/homeserver`, nft tables, and listeners on the gateway and sign-in gate
   ports read from `../gateway/gateway.service` and `../caddy/determinity-trinity-gate`. With any
   collision it exits 3, and a real install writes nothing.
2. Clear each one, keeping a copy as your rollback. Disabling a unit is not enough: its file stays,
   and so does the collision. For the units (repeat for each directory listed):

   ```
   B=/root/hs-layer-backup-$(date +%Y%m%d)
   sudo mkdir -p "$B/units" "$B/cron" "$B/sbin"
   for u in $(systemctl list-unit-files 'hs-*' --no-legend | awk '{print $1}'); do
     sudo systemctl disable --now "$u"                     # stop, disable, remove its .wants links
   done
   sudo mv /etc/systemd/system/hs-* "$B/units/"            # then each other unit directory listed
   sudo systemctl daemon-reload
   sudo systemctl reset-failed 'hs-*'
   ```

   Move `/etc/cron.d/hs-*` to `"$B/cron/"` and comment out the `hs-` lines in a crontab
   (`sudo crontab -e -u <user>` for a spool file). Move the `hs-*` commands and the old wrapper from
   `/usr/local/sbin` to `"$B/sbin/"`. Move `/etc/homeserver/` to `/etc/homeserver.old/`. If you load the
   add-on's firewall, delete the old nft table (`sudo nft delete table <family> <name>`) and its
   `include` line in `/etc/nftables.conf`. `/run/systemd/system` is cleared at reboot; files there come
   from a running tool, so stop that first. To roll back, move the files back and `daemon-reload`.
3. Run the dry run again; it should list no collisions and exit 0. Then install.

The add-on never stops, disables or removes the old layer's units, files or tables.
`--force` installs next to them anyway and still prints every collision; use it only when
you know why each one is safe. It overrides collisions only: an unsupported Trinity version is
refused with or without it.

## Status

Written against the Trinity source tree in `src/backend/routers/`; not yet run against a
live instance. Run each in dry-run first and read the log.
