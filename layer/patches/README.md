# patches: stuck-threshold

## What it does

`stuck-threshold.py` patches `services/monitoring_service.py` inside the backend container when it starts, so the business health check uses `MonitoringConfig.stuck_execution_threshold` instead of a fixed 30 minutes.

Three replacements, each of which must match exactly once as whole lines (any indentation, nothing else on the line; line numbers are from upstream `src/backend/services/monitoring_service.py` at Trinity v1.1.0-rc1, commit bd8b76c1, blob 0121cad7):

| Line | Snippet | Change |
|---|---|---|
| 477-480 | `timeout: float = 10.0` + `) -> BusinessHealthCheck:` in `check_business_health` | adds a `stuck_threshold_s: int = 1800` parameter |
| 545 | `stuck_threshold = datetime.utcnow() - timedelta(minutes=30)` | uses `timedelta(seconds=stuck_threshold_s)` |
| 773 | `check_business_health(agent_name, config.http_timeout)` | passes `stuck_threshold_s=config.stuck_execution_threshold` |

The short `timeout: float = 10.0` text also occurs at line 279, so the first snippet includes the following `) -> BusinessHealthCheck:` line; the full text occurs once. The config field is declared at `src/backend/db_models.py:1391`.

The patch is all or nothing, checks that the result compiles, and is idempotent: when all three patched lines are already there as whole lines (and none of the original ones), it prints `already applied` and exits 0. On upstream-preview images, which already carry the same fix as patch 0010 (in that patch's own wording), it prints `already applied (upstream-preview patch 0010)` and exits 0. A substring is not enough, so a comment or a longer line that happens to contain the text does not count.

It fails loudly. If the target cannot be read or written, a target line is missing (upstream code changed, or a half-patched file), or the result does not compile, it prints one line to stderr (`stuck-threshold patch: target line missing, NOT applied (...)`, `... cannot read ...; NOT applied`, `... cannot write ...; NOT applied`, `... does not compile (...), NOT applied`) and exits 1. The compose hook prints `stuck-threshold patch: start` before each run, and `determinity-addon-check` fails a start that has no status line after it (a script that died), so an earlier start's `applied` never counts. The compose hook runs the backend only when the patch exits 0, so the backend does not start on unpatched code.

## Why

Long agent runs (for example a 60-minute execution timeout) are flagged "stuck" at 30 minutes, even when the operator raised `stuck_execution_threshold`.

## How to enable

1. Copy `stuck-threshold.py` to `$TRINITY_DIR/patches/`.
2. Use `../compose/docker-compose.determinity.yml`, which mounts that directory read-only at `/patches` and runs the patch before the backend command.
3. `determinity-trinity up -d backend`, then `determinity-trinity logs backend | grep "stuck-threshold patch"`. Expect `applied`. `determinity-addon-check` reads the last such line and passes only on exactly `stuck-threshold patch: applied`, `stuck-threshold patch: already applied` or `stuck-threshold patch: already applied (upstream-preview patch 0010)`.

The patched file lives in the container layer, so the patch runs again on every container recreate; a second run in the same container prints `already applied`.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `STUCK_PATCH_TARGET` | `/app/services/monitoring_service.py` | file to patch (set for offline tests) |

## Undo

If the backend does not start and its log says `target line missing, NOT applied`, check whether upstream now honours the setting (the code at the lines above reads the config). If it does, delete the `volumes` and `entrypoint` lines for the backend in `docker-compose.determinity.yml`, remove `patches/stuck-threshold.py`, and run `determinity-trinity up -d backend`. If it does not, the patch needs updating for the new upstream code; until then pin the backend back to the tested image (`TRINITY_BACKEND_IMAGE`, see `../compose/README.md`). Recreating the container also reverts a patch that was applied.

## Test

Run against a copy of the upstream file, not the live one:
```
T=$(mktemp -d); cp src/backend/services/monitoring_service.py $T/m.py
STUCK_PATCH_TARGET=$T/m.py python3 stuck-threshold.py   # applied
STUCK_PATCH_TARGET=$T/m.py python3 stuck-threshold.py   # already applied
python3 -m py_compile $T/m.py
```
The offline cases (applied, already applied, target missing, substring-only matches) are in `../../tests/test_stuck_patch.py`.
