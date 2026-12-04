# determinity-addon

A deterministic control layer for a self-hosted Trinity: an approval gateway for agent actions, a reverse-proxy sign-in gate, an agent firewall, ops timers and a compose override. It installs on an unmodified Trinity and changes none of Trinity's own files or images.

Tested on `abilityai/trinity` v1.0.5 (see `release.json`). Status: v0.1.0 draft.

## Install

```
git clone <repo-url> determinity-addon && cd determinity-addon
./install.sh --trinity-dir /srv/trinity --dry-run
sudo ./install.sh --trinity-dir /srv/trinity
```

Check it later with `determinity-addon-check`. Remove it with `sudo ./install.sh --uninstall`.

Docs: <docs-link>. Issues: <issues-link>. License: Apache-2.0.
