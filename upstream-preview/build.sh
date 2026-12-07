#!/usr/bin/env bash
# Build Trinity (UPSTREAM_TAG below) plus the patches in ./series as local images.
#
#   ./build.sh --check                 fetch, verify, apply, write the manifest (no Docker)
#   ./build.sh --check --tests         ... and run upstream's unit suites against its baselines
#   ./build.sh --preview N [--tests]   ... and build local/trinity-<svc>:v1.1.0-rc1-preview.N
#
# Options:
#   --workdir DIR    where the source tree and the manifest go (default: ./.work)
#   --upstream URL   git URL of abilityai/trinity (default: https://github.com/abilityai/trinity.git)
#   --jobs N         pytest workers for --tests (default: 8)
#   --force          replace an existing local/trinity-*:v1.1.0-rc1-preview.N tag
#
# Exit codes: 0 ok, 2 usage, 3 upstream commit could not be verified,
# 4 a patch did not apply, 5 a unit suite is worse than upstream's baseline, 6 a build failed.
#
# The agent base image (local/trinity-agent-base:...) is built only when a patch
# in the series changes docker/base-image/; it is never tagged
# trinity-agent-base:latest here (README "Agent image" says how and how to undo).
set -euo pipefail

UPSTREAM_TAG="v1.1.0-rc1"
UPSTREAM_COMMIT="bd8b76c120976e830a64fddcaf66b3ebae987079"
SERVICES=(backend frontend scheduler mcp-server)

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
workdir="$here/.work"
upstream_url="https://github.com/abilityai/trinity.git"
preview=""
check_only=0
run_tests=0
jobs=8
force=0

die() { local code="$1"; shift; echo "build.sh: $*" >&2; exit "$code"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --check) check_only=1 ;;
    --tests) run_tests=1 ;;
    --preview) preview="${2:-}"; shift ;;
    --workdir) workdir="${2:-}"; shift ;;
    --upstream) upstream_url="${2:-}"; shift ;;
    --jobs) jobs="${2:-}"; shift ;;
    --force) force=1 ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) die 2 "unknown option: $1" ;;
  esac
  shift
done

if [ "$check_only" = 0 ]; then
  [[ "$preview" =~ ^[0-9]+$ ]] || die 2 "--preview N (a number) is required unless --check"
  command -v docker >/dev/null || die 2 "docker not found"
fi
[[ "$jobs" =~ ^[0-9]+$ ]] || die 2 "--jobs takes a number"

series_file="$here/series"
[ -f "$series_file" ] || die 2 "missing $series_file"
mapfile -t patches < <(grep -v -e '^\s*#' -e '^\s*$' "$series_file")
for p in "${patches[@]}"; do
  [ -f "$here/patches/$p" ] || die 4 "series names $p, but patches/$p does not exist"
done
# A patch that changes the agent image ships only if that image is built too.
agent_image=0
for p in "${patches[@]}"; do
  if grep -q '^diff --git a/docker/base-image/' "$here/patches/$p"; then agent_image=1; fi
done
[ "$agent_image" = 1 ] && SERVICES+=(agent-base)

src="$workdir/src"
out="$workdir/out"
mkdir -p "$workdir" "$out"
# Tests write a lot of temp data; keep it next to the work tree (on disk), never in a RAM-backed /tmp.
export TMPDIR="$workdir/tmp"; rm -rf "$TMPDIR"; mkdir -p "$TMPDIR"
trap 'rm -rf "$TMPDIR"' EXIT

# 1. Fetch upstream by commit and verify it.
echo "== fetch $UPSTREAM_TAG ($UPSTREAM_COMMIT) from $upstream_url"
rm -rf "$src"
git init -q "$src"
git -C "$src" fetch -q --depth 1 "$upstream_url" "$UPSTREAM_COMMIT" \
  || die 3 "could not fetch $UPSTREAM_COMMIT"
got="$(git -C "$src" rev-parse 'FETCH_HEAD^{commit}')"
[ "$got" = "$UPSTREAM_COMMIT" ] || die 3 "fetched $got, expected $UPSTREAM_COMMIT"
tags="$(git ls-remote --tags "$upstream_url" "refs/tags/$UPSTREAM_TAG" "refs/tags/$UPSTREAM_TAG^{}")"
# An annotated tag lists its object and the peeled commit (^{}); a lightweight one only the commit.
tag_commit="$(awk -v t="refs/tags/$UPSTREAM_TAG^{}" '$2 == t {print $1}' <<<"$tags")"
[ -n "$tag_commit" ] || tag_commit="$(awk -v t="refs/tags/$UPSTREAM_TAG" '$2 == t {print $1}' <<<"$tags")"
[ "$tag_commit" = "$UPSTREAM_COMMIT" ] \
  || die 3 "upstream tag $UPSTREAM_TAG points at '${tag_commit:-nothing}', expected $UPSTREAM_COMMIT"
git -C "$src" checkout -q --detach "$UPSTREAM_COMMIT"
echo "   verified: $UPSTREAM_TAG = $UPSTREAM_COMMIT"

# 2. Apply the patches in series order. Any conflict stops the build.
gitc=(git -C "$src" -c user.name=upstream-preview -c user.email=upstream-preview@localhost
      -c commit.gpgsign=false -c core.hooksPath=/dev/null)
for p in "${patches[@]}"; do
  echo "== apply $p"
  if ! "${gitc[@]}" am --quiet --no-3way --committer-date-is-author-date "$here/patches/$p"; then
    "${gitc[@]}" am --abort >/dev/null 2>&1 || true
    die 4 "patch $p does not apply on $UPSTREAM_TAG plus the patches before it. Nothing was built."
  fi
done
head_commit="$(git -C "$src" rev-parse HEAD)"
echo "   tree after ${#patches[@]} patches: $head_commit"

# 3. Unit suites against upstream's own committed baselines.
test_backend="not run"
test_frontend="not run"
if [ "$run_tests" = 1 ]; then
  echo "== backend unit suite (pytest -n $jobs) vs tests/unit_failure_baseline.txt"
  venv="$workdir/venv"
  [ -x "$venv/bin/python" ] || python3 -m venv "$venv"
  "$venv/bin/pip" install -q -r "$src/tests/requirements-test.txt" 'pytest-randomly>=3.15.0' 'pytest-xdist>=3.5.0'
  ( cd "$src/tests" && "$venv/bin/python" -m pytest unit/ -m "not slow" \
      --timeout=300 --timeout-method=signal -n "$jobs" --dist loadfile -p randomly --randomly-seed=12345 \
      --junit-xml="$out/junit-backend.xml" --tb=no -q ) > "$out/pytest-backend.log" 2>&1 || true
  tail -n 3 "$out/pytest-backend.log"
  if "$venv/bin/python" "$src/scripts/ci/check-failure-baseline.py" \
       --xml "$out/junit-backend.xml" --baseline "$src/tests/unit_failure_baseline.txt" \
       --out "$out/baseline-backend.txt"; then
    test_backend="pass (no failure outside tests/unit_failure_baseline.txt)"
  else
    test_backend="FAIL (see $out/baseline-backend.txt)"
  fi

  echo "== frontend: npm ci, check:tokens, test:unit, build"
  if ( cd "$src/src/frontend" && npm ci --no-audit --no-fund \
         && npm run check:tokens && npm run test:unit && npm run build ) > "$out/frontend.log" 2>&1; then
    test_frontend="pass (check:tokens, test:unit, build)"
  else
    test_frontend="FAIL (see $out/frontend.log)"
  fi
  tail -n 5 "$out/frontend.log"
  echo "   backend: $test_backend"
  echo "   frontend: $test_frontend"
fi

tests_failed=0
if [[ "$test_backend" == FAIL* ]] || [[ "$test_frontend" == FAIL* ]]; then
  tests_failed=1
  echo "   a unit suite is worse than upstream's baseline: no images are built" >&2
fi

# 4. Build the images (not with --check, not after a test failure).
declare -A image_id=()
if [ "$check_only" = 0 ] && [ "$tests_failed" = 0 ]; then
  for svc in "${SERVICES[@]}"; do
    tag="local/trinity-$svc:$UPSTREAM_TAG-preview.$preview"
    if docker image inspect "$tag" >/dev/null 2>&1 && [ "$force" = 0 ]; then
      die 6 "$tag already exists. Use a new --preview number (or --force)."
    fi
  done
  for svc in "${SERVICES[@]}"; do
    tag="local/trinity-$svc:$UPSTREAM_TAG-preview.$preview"
    args=()
    case "$svc" in
      backend)    ctx="$src";                  file="$src/docker/backend/Dockerfile"
                  args=(--build-arg "VERSION=$(cat "$src/VERSION")-preview.$preview"
                        --build-arg "GIT_COMMIT=$head_commit"
                        --build-arg "GIT_COMMIT_SUBJECT=$UPSTREAM_TAG preview.$preview"
                        --build-arg "GIT_COMMIT_TIMESTAMP=$(git -C "$src" log -1 --format=%cI)"
                        --build-arg "GIT_BRANCH=$UPSTREAM_TAG-preview"
                        --build-arg "BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)") ;;
      frontend)   ctx="$src/src/frontend";     file="$src/docker/frontend/Dockerfile.prod" ;;
      scheduler)  ctx="$src";                  file="$src/docker/scheduler/Dockerfile" ;;
      mcp-server) ctx="$src/src/mcp-server";   file="$src/src/mcp-server/Dockerfile" ;;
      agent-base) ctx="$src/docker/base-image"; file="$src/docker/base-image/Dockerfile"
                  args=(--build-arg "VERSION=$(cat "$src/VERSION")-preview.$preview") ;;
    esac
    echo "== build $tag"
    docker build --pull -q -f "$file" -t "$tag" "${args[@]}" "$ctx" > /dev/null \
      || die 6 "build of $svc failed"
    image_id[$svc]="$(docker image inspect -f '{{.Id}}' "$tag")"
  done
fi

# 5. Manifest.
manifest="$out/manifest.json"
images_blob="$(for s in "${SERVICES[@]}"; do printf '%s=%s\n' "$s" "${image_id[$s]:-}"; done)"
AGENT_IMAGE="$agent_image" python3 - "$here" "$manifest" "$UPSTREAM_TAG" "$UPSTREAM_COMMIT" "$head_commit" "$preview" \
  "$test_backend" "$test_frontend" "$images_blob" "${patches[@]}" <<'PY'
import hashlib, json, os, pathlib, subprocess, sys, datetime
here, manifest, tag, commit, head, preview, tb, tf, images_blob, *patch_names = sys.argv[1:]
here = pathlib.Path(here)
meta = json.loads((here / "patches.json").read_text())
by_file = {m["file"]: m for m in meta["patches"]}
patches = []
for name in patch_names:
    m = by_file.get(name)
    if m is None:
        sys.exit(f"build.sh: patches.json has no entry for {name}")
    data = (here / "patches" / name).read_bytes()
    patches.append({**m, "sha256": hashlib.sha256(data).hexdigest()})
images = {}
for line in images_blob.splitlines():
    svc, _, iid = line.partition("=")
    if iid:
        images[svc] = {"tag": f"local/trinity-{svc}:{tag}-preview.{preview}", "id": iid}
try:
    addon_commit = subprocess.run(["git", "-C", str(here), "rev-parse", "HEAD"],
                                  capture_output=True, text=True, check=True).stdout.strip()
except Exception:
    addon_commit = None
# The agent image is built when a patch touches docker/base-image (0021 does):
# then the manifest names it, as images.agent-base does, never "not built".
if os.environ.get("AGENT_IMAGE") != "1":
    agent_base_image = "upstream's (not built)"
elif "agent-base" in images:
    agent_base_image = images["agent-base"]["tag"]
else:
    agent_base_image = (f"local/trinity-agent-base:{tag}-preview.{preview} "
                        "(series changes docker/base-image; not built in this run)")
doc = {
    "upstream": {"repo": "abilityai/trinity", "tag": tag, "commit": commit},
    "preview": int(preview) if preview else None,
    "tree_after_patches": head,
    "built_from": addon_commit,
    "built_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "patches": patches,
    "tests": {"backend": tb, "frontend": tf},
    "images": images,
    "agent_base_image": agent_base_image,
}
pathlib.Path(manifest).write_text(json.dumps(doc, indent=2) + "\n")
print("== manifest")
for p in patches:
    link = p.get("upstream_pr") or p.get("upstream_issue") or "-"
    print(f"   {p['file']}  [{p['upstream_status']}]  {p['title']}  {link}")
for svc, img in images.items():
    print(f"   {img['tag']}  {img['id']}")
print(f"   written: {manifest}")
PY

if [ "$check_only" = 0 ] && [ "$tests_failed" = 0 ]; then
  echo
  echo "== compose: put these in Trinity's .env (see upstream-preview/README.md)"
  for svc in "${SERVICES[@]}"; do
    [ "$svc" = agent-base ] && continue  # not a compose service: README "Agent image"
    var="TRINITY_$(echo "$svc" | tr 'a-z-' 'A-Z_')_IMAGE"
    echo "$var=local/trinity-$svc:$UPSTREAM_TAG-preview.$preview"
  done
  if [ "$agent_image" = 1 ]; then
    echo
    echo "== agent image: local/trinity-agent-base:$UPSTREAM_TAG-preview.$preview (see README \"Agent image\")"
  fi
fi
[ "$tests_failed" = 0 ] || exit 5
