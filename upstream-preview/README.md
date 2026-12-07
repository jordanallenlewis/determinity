# upstream-preview

Changes sent (or about to be sent) to `abilityai/trinity`, applied to the v1.1.0-rc1 release and built as local images, so a box can run them before upstream releases them.

This is not a fork. Each file in `patches/` is exactly the diff of one upstream pull request: a merged one that is not released yet, or one that is still a draft or under review. Nothing here adds a name, mark, color or icon to Trinity.

## Build

```
./build.sh --check --tests          # fetch v1.1.0-rc1 by commit, verify it, apply every patch, run the unit suites
./build.sh --preview 1 --tests      # the same, then build the images
```

`build.sh`:

1. fetches `abilityai/trinity` at commit `bd8b76c120976e830a64fddcaf66b3ebae987079` and checks that tag `v1.1.0-rc1` points at it;
2. applies the patches in the order of `series`, and stops at the first one that does not apply (exit 4, nothing built);
3. with `--tests`: runs upstream's backend unit suite and checks the failures against upstream's own `tests/unit_failure_baseline.txt` (with `scripts/ci/check-failure-baseline.py`), then the frontend's `check:tokens`, `test:unit` and `build`. If either is worse than upstream's baseline, no image is built (exit 5);
4. builds `local/trinity-backend`, `-frontend`, `-scheduler` and `-mcp-server`, tagged `v1.1.0-rc1-preview.<N>`, and `local/trinity-agent-base` with the same tag when a patch in the series changes `docker/base-image/` (0021 does). It refuses to reuse a tag. It never retags `trinity-agent-base:latest`, which agents run: see "Agent image" below;
5. writes `.work/out/manifest.json` (upstream commit, each patch with its sha256 and upstream link, test results, image tags and IDs) and prints it, with the four `.env` lines to use.

## Run it

`docker-compose.upstream-preview.yml` points the four image lines at variables in Trinity's `.env` (`TRINITY_BACKEND_IMAGE`, `TRINITY_FRONTEND_IMAGE`, `TRINITY_SCHEDULER_IMAGE`, `TRINITY_MCP_SERVER_IMAGE`). Unset, each falls back to upstream's own line. Use it as the last `-f` file. If an earlier host file pins these images itself (by digest or tag), set all four variables (the pinned values are the rollback) and compare `config | grep image:` with and without this file before the first `up -d`. A host that already names these variables differently uses its own names here.

- **Switch to the preview:** set the four variables to the tags `build.sh` printed, then `up -d backend frontend scheduler mcp-server`.
- **Roll back:** set them to the stock images by digest (`ghcr.io/abilityai/trinity-<svc>@sha256:...`), or, only on a host whose own files do not pin images, remove them; then run the same `up -d`. TODO-ASSEMBLY: state whether any patch adds a database migration (grep the series for migrations/ and schema changes) and what a rollback does to it.

Shared Codex auth (patch 0020): the preview's backend gets `CODEX_SHARED_AUTH_DIR` only from `docker-compose.hosted.yml`, which with 0020 applied passes `${CODEX_SHARED_AUTH_DIR:-}` through from Trinity's `.env` or the shell. Neither `docker-compose.determinity.yml` nor `docker-compose.upstream-preview.yml` sets it, so with the variable unset in `.env` the shared option stays off (`shared_codex_auth` answers 503); set it in `.env` to a host directory holding the shared `auth.json` to exercise it. A host file that sets it for the backend is not in this repo and was not checked.

One refresher for the shared Codex login (patch 0021): a ChatGPT-plan refresh token is single-use, so agents no longer refresh the shared login. A read-only `auth.json` alone is not enough, because the Codex CLI (0.147.0) sends the network refresh before it writes the file, and drops the new tokens when the write fails. With 0021:

- The host runs `scripts/deploy/codex-auth-refresh.py --dir <login dir>` as root, from a timer (every 15 minutes) or by hand. `<login dir>/auth.json` is the full `codex login` output, mode 600, and is never mounted. The script writes the agents' copy to `<login dir>/agent/auth.json` (empty refresh token, owned by uid 1000, mode 600, owner and mode fixed on every run). Under an exclusive lock it refreshes only when the access token expires within 6 hours, and never twice within an hour (`--min-interval`; `--force` overrides). `--status` prints the expiry and whether the agents' copy is in sync, with no network call and no token. It refuses a `--view-dir` that is the login directory (that would wipe the login's refresh token) and a view directory or file that is a symlink.
- The refresh spends the old refresh token, so the script creates the login's temp file before the network call: a directory it cannot write fails with the old token unspent (exit 2). If the new login still cannot replace `auth.json` after a successful refresh, it stays on disk, mode 600, in the file named on stderr (exit 3, no token printed): move that file over `<login dir>/auth.json`, then run the script again. Exit 1 is a refused or failed refresh, files unchanged.
- `CODEX_SHARED_AUTH_DIR` must name `<login dir>/agent`, not the login directory. The backend mounts it read-only. If the mounted file has a refresh token (the full login mounted by mistake), the runtime switch is undone and refused (409) and a turn is refused (503), because any tool in the agent could read that token.
- Each turn copies that file into the agent's `$CODEX_HOME/auth.json`. A turn rejected for auth before any tool ran (a 401, or Codex's "access token could not be refreshed" / "Failed to refresh token") copies it again and retries once. It is not retried when the turn was cancelled (a cancel between the two attempts also stops the second), or on a resumed thread, where Codex may already have written the prompt into the thread.

Agent image: the per-turn copy and the retry are in the agent image, so 0021 does nothing until agents run the image `build.sh` built. Agents run `trinity-agent-base:latest`. Note its current ID (`docker image inspect -f '{{.Id}}' trinity-agent-base:latest`; that is the rollback), then `docker tag local/trinity-agent-base:v1.1.0-rc1-preview.<N> trinity-agent-base:latest`. An agent moves to it at its next recreate, which the runtime switch below does. Roll back: `docker tag <the noted ID> trinity-agent-base:latest`, then recreate the agents the same way.

Moving a box from 0020 alone, in this order:

1. Switch each shared-auth agent off shared auth first (`PUT /api/agents/<name>/runtime` with `{"type": "codex"}` and no `shared_codex_auth`), or stop it. The refresher's first run rewrites the login as root, mode 600, and an agent still on 0020's read-write mount of the login directory would lose read.
2. Build the preview with `--preview <N>`, switch the backend to it, and put the agent image in place (above).
3. Put the current shared `auth.json` in the login directory, run the script once by hand and check `--status`, then enable its timer.
4. Point `CODEX_SHARED_AUTH_DIR` at `<login dir>/agent` and recreate the backend.
5. Switch each agent back with `shared_codex_auth`. The switch always drops the bind it carried from 0020 before it mounts the new directory read-only, and the agent's next start removes the old link.

Undo, in this order: stop and disable the refresher's timer; give uid 1000 back 0020's access to the login (`setfacl -m u:1000:rwx <login dir>` and `setfacl -m u:1000:rw <login dir>/auth.json`); point `CODEX_SHARED_AUTH_DIR` back at the login directory; drop 0021 from `series`, rebuild, switch the backend to that build and recreate it; put the agent image back (above); in each shared-auth agent remove `$CODEX_HOME/auth.json.shared-copy` (0021's marker, which 0020 does not know); then repeat the runtime switch with `shared_codex_auth` on each shared-auth agent, so running containers drop the read-only mount and 0020 links the shared file again.

The preview images already contain the stuck-threshold fix, so the override switches off the add-on's start-time `stuck-threshold` hook; run `determinity-addon-check --no-log` while they are in use.

## The patches

Status: **draft** (written, not sent), **sent** (open upstream), **merged** (in upstream `dev`, not in a release yet), **released** (in an upstream release).

**A patch is deleted from `series` and `patches/` when upstream releases it.** When the box moves to that upstream release, the preview is rebuilt on it with the remaining patches, or retired when none remain.

| Order | Patch | What it changes | Upstream | Status |
|---|---|---|---|---|
| (filled per patch; `patches.json` holds the same data for `build.sh`) | | | | |
