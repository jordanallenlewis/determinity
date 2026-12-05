#!/usr/bin/env bash
# Build the determinity hardened agent image and print its digest.
#
#   ./build.sh [--base-tag TAG] [--base-image REF] [--tag NAME:TAG] [--as-latest] [--push REPO]
#              [--profile NAME]... [--build-arg KEY=VALUE]... [--record FILE] [--force] [--dry-run]
#
#   --base-tag     upstream agent base tag (default: release.json tested_upstream.tag). A tag that is not in
#                  release.json supported_upstream_tags is refused unless --force (same contract as install.sh).
#   --base-image   upstream image repository (default ghcr.io/abilityai/trinity-agent-base)
#   --tag          local tag for the result (default trinity-agent-base:<base-tag>-determinity, which matches
#                  Trinity's default base-image allowlist "trinity-agent-base:*")
#   --as-latest    also tag the result trinity-agent-base:latest, the reference Trinity creates agents from.
#                  The previous :latest is kept as trinity-agent-base:stock-<id12> first, unless it already is
#                  a determinity image, so it can be restored (see README, Undo).
#   --push REPO    also push to REPO:<base-tag>-determinity and print the registry digest
#   --profile NAME bake a tool set in at build time (repeatable; agents cannot install packages at runtime):
#                    browser  shared libraries headless Chrome/Chromium needs (puppeteer, playwright)
#                    k8s      kubectl (KUBECTL_VERSION, default v1.30.5), verified against its published sha256
#   --no-pull      do not pass --pull (implied when --base-image has no registry path, i.e. a local image)
#   --record FILE  write a JSON build record (base, tags, image id, registry digest)
#   --dry-run      print the docker commands, run nothing
#
# After the build it runs two checks in the new image and fails if either fails: the self-test in --strict mode,
# and "no sudo binary, no sudoers file".
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
DOCKER=${DOCKER:-docker}

# rel tested | rel supported: the tested upstream tag, or the space-separated supported tags, from release.json
rel() {
  python3 -I - "$REPO/release.json" "$1" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
tested = r["tested_upstream"]["tag"]
print(tested if sys.argv[2] == "tested" else " ".join(r.get("supported_upstream_tags", [tested])))
PY
}

base_image=ghcr.io/abilityai/trinity-agent-base
base_tag=$(rel tested)
tag=""
as_latest=0
push=""
record=""
force=0
dry=0
no_pull=0
build_args=()
profiles=()
while [ $# -gt 0 ]; do
  case "$1" in
    --base-tag) base_tag=$2; shift 2 ;;
    --base-image) base_image=$2; shift 2 ;;
    --tag) tag=$2; shift 2 ;;
    --as-latest) as_latest=1; shift ;;
    --push) push=$2; shift 2 ;;
    --build-arg) build_args+=(--build-arg "$2"); shift 2 ;;
    --record) record=$2; shift 2 ;;
    --force) force=1; shift ;;
    --dry-run) dry=1; shift ;;
    --no-pull) no_pull=1; shift ;;
    --profile) profiles+=("$2"); shift 2 ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "build.sh: unknown argument: $1" >&2; exit 2 ;;
  esac
done
case "$base_tag" in
  ""|*[!A-Za-z0-9._-]*) echo "build.sh: bad --base-tag: '$base_tag'" >&2; exit 2 ;;
esac
supported=$(rel supported)
case " $supported " in
  *" $base_tag "*) ;;
  *) if [ "$force" = 1 ]; then
       echo "warning: base tag $base_tag is not tested ($supported); --force given"
     else
       echo "build.sh: base tag $base_tag is not a tested version ($supported). Re-run with --force to build anyway." >&2
       exit 2
     fi ;;
esac
[ -n "$tag" ] || tag="trinity-agent-base:${base_tag}-determinity"

# Profiles: package sets for agents that need more than the base tools. Debian 12 (bookworm) names.
profile_pkgs=""
profile_names=""
for p in ${profiles[@]+"${profiles[@]}"}; do
  case "$p" in
    browser) profile_pkgs="$profile_pkgs libglib2.0-0 libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libdbus-1-3 libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 libasound2 libpango-1.0-0 libcairo2 libx11-xcb1 libxshmfence1 fonts-liberation" ;;
    k8s) case " ${build_args[*]-} " in *" KUBECTL_VERSION="*) ;; *) build_args+=(--build-arg "KUBECTL_VERSION=v1.30.5") ;; esac ;;
    *) echo "build.sh: unknown --profile: '$p' (known: browser, k8s)" >&2; exit 2 ;;
  esac
  profile_names="${profile_names:+$profile_names,}$p"
done
[ -z "$profile_names" ] || build_args+=(--build-arg "PROFILE_APT_PACKAGES=${profile_pkgs# }" --build-arg "PROFILES=$profile_names")

run() {
  printf '+'; printf ' %q' "$@"; printf '\n'
  [ "$dry" = 1 ] || "$@"
}

iidfile=$(mktemp "${TMPDIR:-/tmp}/determinity-iid.XXXXXX")
trap 'rm -f "$iidfile"' EXIT
# A base without a registry path (e.g. a locally built trinity-agent-base:<tag>) exists only in
# the local image store; --pull would send it to Docker Hub and fail. --no-pull forces the same.
pull_args=(--pull)
case "$base_image" in */*) ;; *) pull_args=() ;; esac
[ "$no_pull" = 1 ] && pull_args=()
run "$DOCKER" build ${pull_args[@]+"${pull_args[@]}"} --iidfile "$iidfile" \
  --build-arg "BASE_IMAGE=$base_image" --build-arg "BASE_TAG=$base_tag" ${build_args[@]+"${build_args[@]}"} \
  -t "$tag" "$HERE"
run "$DOCKER" run --rm --network none --entrypoint /usr/local/bin/determinity-selftest "$tag" --strict
run "$DOCKER" run --rm --network none --entrypoint /bin/sh "$tag" -c '! command -v sudo && ! test -e /etc/sudoers'

if [ "$as_latest" = 1 ]; then
  if [ "$dry" = 1 ]; then
    run "$DOCKER" tag trinity-agent-base:latest "trinity-agent-base:stock-<id12>"
  else
    cur=$("$DOCKER" image inspect --format '{{.Id}}' trinity-agent-base:latest 2>/dev/null || true)
    hardened=$("$DOCKER" image inspect --format '{{index .Config.Labels "io.determinity.hardened"}}' trinity-agent-base:latest 2>/dev/null || true)
    if [ -n "$cur" ] && [ -z "$hardened" ]; then
      short=${cur#sha256:}
      run "$DOCKER" tag trinity-agent-base:latest "trinity-agent-base:stock-${short:0:12}"
    fi
  fi
  run "$DOCKER" tag "$tag" trinity-agent-base:latest
fi

repo_digest=""
if [ -n "$push" ]; then
  remote="$push:${base_tag}-determinity"
  run "$DOCKER" tag "$tag" "$remote"
  run "$DOCKER" push "$remote"
  if [ "$dry" = 0 ]; then
    repo_digest=$("$DOCKER" image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$remote" | grep -F "$push@" | head -n 1 || true)
  fi
fi

image_id=$([ "$dry" = 1 ] && echo "(dry run)" || cat "$iidfile")
echo "image: $tag"
echo "image id: $image_id"
[ -z "$repo_digest" ] || echo "registry digest: $repo_digest"
if [ -n "$record" ] && [ "$dry" = 0 ]; then
  python3 -I - "$record" "$base_image:$base_tag" "$tag" "$image_id" "$repo_digest" "$as_latest" <<'PY'
import json, sys, time
path, base, tag, iid, digest, latest = sys.argv[1:]
rec = {"base": base, "tag": tag, "image_id": iid, "registry_digest": digest or None,
       "tagged_latest": latest == "1", "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
with open(path, "w") as fh:
    json.dump(rec, fh, indent=1, sort_keys=True)
    fh.write("\n")
PY
  echo "record: $record"
fi
