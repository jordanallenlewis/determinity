# compose: Trinity on a single host

`docker-compose.determinity.yml` is an override for Trinity's pull-only compose file (`docker-compose.hosted.yml`). It does not change what is inside any image. It:

- pins the backend, frontend, scheduler and MCP server images by digest to the tested upstream release (`release.json` `images`), so `TRINITY_IMAGE_TAG` in `.env` no longer moves them. Each pin reads a variable first (`TRINITY_BACKEND_IMAGE`, `TRINITY_FRONTEND_IMAGE`, `TRINITY_SCHEDULER_IMAGE`, `TRINITY_MCP_SERVER_IMAGE`, the same names `upstream-preview/` uses); set one in `.env` to run another image. `determinity-addon-check` reports a running image that is not its pin and changes nothing;

- binds the backend, MCP server and Vector ports to `127.0.0.1` only (`!override`; stock publishes the backend on `0.0.0.0:8000`);
- moves the MCP server to host port 18080 (8080 is commonly taken);
- sets example memory limits and `cpu_shares`;
- makes the backend and scheduler wait for a healthy postgres;
- puts the OpenTelemetry collector behind an `otel` profile, loopback only;
- mounts `../patches` and runs `patches/stuck-threshold.py` before the backend starts . If the patch cannot be applied, it prints one `stuck-threshold patch: ...` line to stderr and exits 1, and the backend does not start: `determinity-trinity logs backend` shows why. If the script is absent (the add-on was uninstalled and this container not yet recreated), the hook prints `stuck-threshold patch: script absent, NOT applied` and starts the backend unpatched; `install.sh --uninstall` prints the command that recreates the backend without the override. On upstream-preview images, which carry the same fix as patch 0010, the patch prints `already applied (upstream-preview patch 0010)`. See `../patches/README.md` for what to do then.

`trinity` is a wrapper that runs `docker compose -p trinity -f docker-compose.hosted.yml -f docker-compose.determinity.yml "$@"` from `$TRINITY_DIR`. Run compose through it, never bare. `install.sh` installs it as `determinity-trinity`.

Needs Docker Compose 2.24 or newer (for `!override`). Set `FRONTEND_BIND_ADDRESS=127.0.0.1` in `.env`.

| Variable | Default | Meaning |
|---|---|---|
| `TRINITY_DIR` | `/srv/trinity` | directory with the compose files and `.env` (used by the wrapper) |
| `BOX_BACKEND_PORT` | `8000` | host loopback port for the backend |
| `BOX_MCP_PORT` | `18080` | host loopback port for the MCP server |
| `BOX_VECTOR_PORT` | `8686` | host loopback port for Vector |
| `BOX_PATCHES_DIR` | `./patches` | host directory mounted at `/patches` |
| `TRINITY_BACKEND_IMAGE` | backend digest in `release.json` | backend image (likewise `TRINITY_FRONTEND_IMAGE`, `TRINITY_SCHEDULER_IMAGE`, `TRINITY_MCP_SERVER_IMAGE`) |

With `upstream-preview/docker-compose.upstream-preview.yml` listed after this file, an unset variable falls back to that file's own line (upstream's tag), not to the digest here. Set all four variables when you use both files.

Undo: run compose with the base file only, or run `install.sh --uninstall`.
