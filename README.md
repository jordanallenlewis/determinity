# determinity-addon

A deterministic control layer for a self-hosted Trinity: an approval gateway for agent actions, a reverse-proxy sign-in gate, an agent firewall, ops timers and a compose override. It installs on an unmodified Trinity and changes none of Trinity's own files or images.

Targets `abilityai/trinity` v1.1.0-rc1 (see `release.json`); the installer refuses any other `TRINITY_IMAGE_TAG`. Status: v0.1.0 draft.

## Install

```
git clone <repo-url> determinity-addon && cd determinity-addon
./install.sh --trinity-dir /srv/trinity --dry-run
sudo ./install.sh --trinity-dir /srv/trinity
```

Check it later with `determinity-addon-check`. Remove it with `sudo ./install.sh --uninstall`.

Exit codes: 0 done (or a clean dry run); 2 usage error or refused (unknown component, not a stock Trinity
directory, unsupported `TRINITY_IMAGE_TAG`); 3 collisions with an older layer, in a dry run and a real run
(a real run writes nothing). `--force` overrides collisions only, never the version check.

Docs: <docs-link>. Issues: <issues-link>. License: Apache-2.0.

## upstream-preview (optional)

`upstream-preview/` builds stock Trinity v1.0.5 plus a short list of patches, one per upstream contribution
(drafts, sent, or merged upstream but not yet released), as local images. Nothing is branded. A patch is
deleted once upstream releases it. See `upstream-preview/README.md`.
