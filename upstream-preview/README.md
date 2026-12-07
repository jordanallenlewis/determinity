# upstream-preview

Changes sent (or about to be sent) to `abilityai/trinity`, applied to the v1.0.5 release and built as local images, so a box can run them before upstream releases them.

This is not a fork. Each file in `patches/` is exactly the diff of one upstream pull request: a merged one that is not released yet, or one that is still a draft or under review. Nothing here adds a name, mark, color or icon to Trinity.

## Build

```
./build.sh --check --tests          # fetch v1.0.5 by commit, verify it, apply every patch, run the unit suites
./build.sh --preview 1 --tests      # the same, then build the four images
```

`build.sh`:

1. fetches `abilityai/trinity` at commit `87e21ffabb1488f17e47aeb423c06c3d3bcee842` and checks that tag `v1.0.5` points at it;
2. applies the patches in the order of `series`, and stops at the first one that does not apply (exit 4, nothing built);
3. with `--tests`: runs upstream's backend unit suite and checks the failures against upstream's own `tests/unit_failure_baseline.txt` (with `scripts/ci/check-failure-baseline.py`), then the frontend's `check:tokens`, `test:unit` and `build`. If either is worse than upstream's baseline, no image is built (exit 5);
4. builds `local/trinity-backend`, `-frontend`, `-scheduler` and `-mcp-server`, tagged `v1.0.5-preview.<N>`. It refuses to reuse a tag. The agent base image is not built: agents keep upstream's image;
5. writes `.work/out/manifest.json` (upstream commit, each patch with its sha256 and upstream link, test results, image tags and IDs) and prints it, with the four `.env` lines to use.

## Run it

`docker-compose.upstream-preview.yml` points the four image lines at variables in Trinity's `.env` (`TRINITY_BACKEND_IMAGE`, `TRINITY_FRONTEND_IMAGE`, `TRINITY_SCHEDULER_IMAGE`, `TRINITY_MCP_SERVER_IMAGE`). Unset, each falls back to upstream's own line. Use it as the last `-f` file. If an earlier host file pins these images itself (by digest or tag), set all four variables (the pinned values are the rollback) and compare `config | grep image:` with and without this file before the first `up -d`. A host that already names these variables differently uses its own names here.

- **Switch to the preview:** set the four variables to the tags `build.sh` printed, then `up -d backend frontend scheduler mcp-server`.
- **Roll back:** set them to the stock images by digest (`ghcr.io/abilityai/trinity-<svc>@sha256:...`), or, only on a host whose own files do not pin images, remove them; then run the same `up -d`. TODO-ASSEMBLY: state whether any patch adds a database migration (grep the series for migrations/ and schema changes) and what a rollback does to it.

Shared Codex auth (patch 0020): the preview's backend gets `CODEX_SHARED_AUTH_DIR` only from `docker-compose.hosted.yml`, which with 0020 applied passes `${CODEX_SHARED_AUTH_DIR:-}` through from Trinity's `.env` or the shell. Neither `docker-compose.determinity.yml` nor `docker-compose.upstream-preview.yml` sets it, so with the variable unset in `.env` the shared option stays off (`shared_codex_auth` answers 503); set it in `.env` to a host directory holding the shared `auth.json` to exercise it. A host file that sets it for the backend is not in this repo and was not checked.

One refresher for the shared Codex login (patch 0021): a ChatGPT-plan refresh token is single-use, so agents no longer refresh the shared login. A read-only `auth.json` alone is not enough, because the Codex CLI (0.147.0) sends the network refresh before it writes the file, and drops the new tokens when the write fails. With 0021:

- The host runs `scripts/deploy/codex-auth-refresh.py --dir <login dir>` as root, from a timer (every 15 minutes) or by hand. `<login dir>/auth.json` is the full `codex login` output, mode 600, and is never mounted. The script writes the agents' copy to `<login dir>/agent/auth.json` (empty refresh token, owned by uid 1000, mode 600). Under an exclusive lock it refreshes only when the access token expires within 6 hours. `--status` prints the expiry and whether the agents' copy is in sync, with no network call and no token.
- `CODEX_SHARED_AUTH_DIR` must name `<login dir>/agent`, not the login directory. The backend mounts it read-only.
- Each turn copies that file into the agent's `$CODEX_HOME/auth.json`. A turn rejected for auth before any tool ran copies it again and retries once.
- Moving a box from 0020 alone: put the current shared `auth.json` in the login directory, run the script once, point `CODEX_SHARED_AUTH_DIR` at `<login dir>/agent`, recreate the backend, then repeat the runtime switch with `shared_codex_auth` on each shared-auth agent. A recreate keeps a carried mount's old rw mode, and the repeated switch makes it read-only. The agent's next start removes the old link. Undo: drop 0021 from `series`, rebuild, and point `CODEX_SHARED_AUTH_DIR` back at the directory of the full login.

The preview images already contain the stuck-threshold fix, so the override switches off the add-on's start-time `stuck-threshold` hook; run `determinity-addon-check --no-log` while they are in use.

## The patches

Status: **draft** (written, not sent), **sent** (open upstream), **merged** (in upstream `dev`, not in a release yet), **released** (in an upstream release).

**A patch is deleted from `series` and `patches/` when upstream releases it.** When the box moves to that upstream release, the preview is rebuilt on it with the remaining patches, or retired when none remain.

| Order | Patch | What it changes | Upstream | Status |
|---|---|---|---|---|
| (filled per patch; `patches.json` holds the same data for `build.sh`) | | | | |
