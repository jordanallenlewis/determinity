# determinity-addon

A deterministic control layer for a self-hosted Trinity: an approval gateway for agent actions, a reverse-proxy sign-in gate, an agent firewall, ops timers and a compose override. It installs on an unmodified Trinity and changes none of Trinity's own files or images.

Targets `abilityai/trinity` v1.1.0-rc1 (see `release.json`). With the image pins in use (pin mode: no `TRINITY_<SVC>_IMAGE` set), the installer refuses any `TRINITY_IMAGE_TAG` other than `v1.1.0-rc1` (or `1.1.0-rc1`), including `latest` (upstream's `.env.example` default), an empty value, a missing line and a missing or unreadable `.env`; `--force` does not pass it. With all four `TRINITY_<SVC>_IMAGE` set (override mode) the variables choose the images and the version gate does not cover them; the installer and `determinity-addon-check` say so. Status: v0.1.0 draft.

**One-way for the database.** The first `determinity-trinity up -d` after install runs the backend at the v1.1.0-rc1 pin, and that backend migrates the database at boot. A v1.0.x backend cannot start on the migrated database, so uninstalling the add-on does not take a box back to v1.0.x. Take a database backup before that first `up -d` (`layer/ops/README.md`, "Before the first up -d"); a rollback restores it.

## Install

```
git clone <repo-url> determinity-addon && cd determinity-addon
./install.sh --trinity-dir /srv/trinity --dry-run
sudo ./install.sh --trinity-dir /srv/trinity
```

Check it later with `determinity-addon-check`. Remove it with `sudo ./install.sh --uninstall`.

Exit codes: 0 done (or a clean dry run); 2 usage error or refused (unknown component, not a stock Trinity
directory, unsupported or unreadable `TRINITY_IMAGE_TAG` in pin mode, a partial set of image variables); 3 collisions with an older layer, in a dry run and a real run
(a real run writes nothing). `--force` overrides collisions only, never the version check.

Docs: <docs-link>. Issues: <issues-link>. License: Apache-2.0.

## upstream-preview (optional)

`upstream-preview/` builds stock Trinity v1.0.5 plus a short list of patches, one per upstream contribution
(drafts, sent, or merged upstream but not yet released), as local images. Nothing is branded. A patch is
deleted once upstream releases it. See `upstream-preview/README.md`.
