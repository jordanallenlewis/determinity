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

**What the add-on replaces, and what it does not.** It replaces the older layer's gateway,
sign-in gate, agent firewall, caretaker, ops desk, capguard and compose override. It has no
installer component for the older layer's GitHub broker (`hs-ghbroker`, `ghbroker.service`),
merge gate (`hs-merge-gate`, `merge-gate.service` + `merge-gate.timer`), review signer
(`hs-review-signer`, `review-signer.socket` + `review-signer@.service`) or release timer
(`hs-release`, `hs-release.timer`). The broker, merge gate and signer units are not named
`hs-*`, but they run `hs-*` commands and read `/etc/homeserver`, so the scan lists them too:
once step 2 moves those files they would fail at their next start. Decide for each one
before you start:

- **Retire it** (stop it on purpose; nothing replaces it): it goes with the rest in step 2.
- **Keep it**: leave its unit, its `hs-*` command and its `/etc/homeserver/<piece>/` folder
  where they are (do not move them). The scan then keeps listing exactly those, so the
  install needs `--force`; check that the dry run lists nothing else first.

1. List the collisions, as root (without root the scan cannot read
   `/var/spool/cron/crontabs` and says so in a warning):

   ```
   sudo ./install.sh --trinity-dir DIR --dry-run
   ```

   It prints `collision: <kind> <name>` for `hs-*` units in every systemd unit path
   (`/etc/systemd/system`, `/usr/local/lib/systemd/system`, `/lib/systemd/system`,
   `/usr/lib/systemd/system`, `/run/systemd/system`), the older layer's units that are not named
   `hs-*` (above), `hs-*` cron jobs (`/etc/cron.d/hs-*`, a line in any `/etc/cron.d` file, in
   `/etc/crontab` or in `/var/spool/cron/crontabs/*` whose command is an `hs-*` command, and
   `/etc/cron.{hourly,daily,weekly,monthly}/hs-*`), `hs-*` commands and an older `trinity`
   compose wrapper in `/usr/local/sbin`, `/etc/homeserver`, the older compose files
   `docker-compose.box.yml` and `release.env` in DIR, nft tables, and listeners on the gateway
   and sign-in gate ports read from `../gateway/gateway.service` and
   `../caddy/determinity-trinity-gate`. With any collision it exits 3, and a real install
   writes nothing. If `TRINITY_IMAGE_TAG` is refused (exit 2), the collisions are still listed
   above the refusal; set the tag or the four image variables first (step 4).
2. Clear each one, keeping a copy as your rollback. Disabling a unit is not enough: its file
   stays, and so does the collision. Units (the `hs-*` ones, plus the broker, merge gate and
   signer units you retire; repeat the `mv` for each unit directory the dry run named):

   ```
   B=/root/hs-layer-backup-$(date +%Y%m%d)
   sudo mkdir -p "$B/units" "$B/cron" "$B/sbin" "$B/compose"
   RETIRE="ghbroker.service merge-gate.timer merge-gate.service review-signer.socket"  # drop what you keep
   for u in $(systemctl list-unit-files 'hs-*' --no-legend | awk '{print $1}') $RETIRE; do
     sudo systemctl disable --now "$u"                     # stop, disable, remove its .wants links
   done
   sudo mv /etc/systemd/system/hs-* "$B/units/"            # then each other unit directory listed
   for u in $RETIRE review-signer@.service; do
     [ -e "/etc/systemd/system/$u" ] && sudo mv "/etc/systemd/system/$u" "$B/units/"
   done
   sudo systemctl daemon-reload
   sudo systemctl reset-failed 'hs-*' $RETIRE
   ```

   Cron: move `/etc/cron.d/hs-*` and `/etc/cron.{hourly,daily,weekly,monthly}/hs-*` to
   `"$B/cron/"`, and comment out each listed line (`sudo crontab -e -u <user>` for a spool
   file). Commands: move the `hs-*` commands and the old wrapper from `/usr/local/sbin` to
   `"$B/sbin/"` (leave the `hs-*` command of a piece you keep). Config: move `/etc/homeserver/`
   to `/etc/homeserver.old/` (or, when you keep a piece, everything in it but that piece's
   folder). Compose: move `docker-compose.box.yml` and `release.env` from DIR to
   `"$B/compose/"` (step 4 says what replaces them). `/run/systemd/system` is cleared at
   reboot; files there come from a running tool, so stop that first.

   Firewall: the old `homeserver*` nft table is a collision whether or not you load the
   add-on's firewall, so delete it in every cut-over. From that delete until a new table
   loads, agent containers are not fenced. Keep the gap to one step: install first (step 5),
   then swap the tables in one command (use the table the dry run printed; `inet homeserver_agents`
   below):

   ```
   sudo nft list table inet homeserver_agents | sudo tee "$B/homeserver_agents.nft" >/dev/null  # rollback copy
   sudo nft delete table inet homeserver_agents && sudo nft -f /etc/determinity/firewall/agents.nft
   ```

   Then replace the old table's `include` line in `/etc/nftables.conf` with
   `include "/etc/determinity/firewall/agents.nft"` (`../firewall/README.md`). Until you are
   ready for that swap, the old table is the one collision left, and step 5 needs `--force`
   for it alone. If you run without the add-on's firewall, delete the old table and its
   `include` line, and know that agents are unfenced from then on.

   To roll back: move the files back, `daemon-reload`, `sudo nft -f "$B/homeserver_agents.nft"`.
3. Run the dry run again (as root). It should list no collisions (or only the pieces you keep
   and the old nft table, above) and exit 0.
4. **Compose and images.** The older layer ran its own images through `hs-trinity`, with
   `docker-compose.box.yml` and `release.env` (`DETERMINITY_<SVC>_IMAGE`). `determinity-trinity`
   reads neither. The first `determinity-trinity up -d` after the cut-over recreates backend,
   frontend, scheduler and mcp-server at the v1.1.0-rc1 pins, or at `TRINITY_<SVC>_IMAGE` from
   DIR/.env. For no change, set all four `TRINITY_<SVC>_IMAGE` in DIR/.env to the images the box
   runs now (`docker inspect --format '{{.Config.Image}}'` on each container). With none of the
   four set (pin mode), `TRINITY_IMAGE_TAG` must be `v1.1.0-rc1` and the install refuses
   anything else. Step 5 reads the result back before anything is recreated.
5. **Before the first up -d.** If the four services will change version (pin mode on a box
   that ran another version, or new image variables), back up the database first. The
   v1.1.0-rc1 backend migrates the database when it starts, and a backend of an older version
   (v1.0.x) cannot start on it afterwards: uninstalling the add-on does not undo that, and
   only this backup does.

   ```
   sudo sh -c 'cd DIR && docker compose -p trinity -f docker-compose.hosted.yml exec -T postgres \
     pg_dump -U trinity -Fc trinity > /root/trinity-before-addon.dump'
   ```

   (Upstream's bundled postgres service, user and database are all `trinity`. If `DATABASE_URL`
   in DIR/.env points at another database, back that one up instead.)

   Check the dump is not empty. Then install, read the images back, and only then recreate:

   ```
   sudo ./install.sh --trinity-dir DIR
   sudo TRINITY_DIR=DIR determinity-trinity config --images   # must list the four images you expect
   sudo TRINITY_DIR=DIR determinity-trinity up -d
   ```

   To roll back the database: stop the backend and scheduler, `pg_restore --clean` the dump into
   the same database, and start the old images again.

The add-on never stops, disables or removes the old layer's units, files or tables.
`--force` installs next to them anyway and still prints every collision; use it only when
you know why each one is safe. It overrides collisions only: an unsupported Trinity version,
an unreadable `TRINITY_IMAGE_TAG` in pin mode and a partial set of image variables are
refused with or without it.

## Status

Written against the Trinity source tree in `src/backend/routers/`; not yet run against a
live instance. Run each in dry-run first and read the log.
