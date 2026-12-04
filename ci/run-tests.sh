#!/usr/bin/env bash
# Runs the add-on's own tests, then every layer test_*.py suite (each from its own folder so it imports the
# module beside it, as the VM run did). Fails if any suite fails or none is found.
set -euo pipefail
cd "$(dirname "$0")/.."
failed=()
echo "== tests/ (installer, drift check)"
if ! PYTHONDONTWRITEBYTECODE=1 python3 -I -m unittest discover -s tests; then failed+=("tests/"); fi
mapfile -t suites < <(find layer -name 'test_*.py' -not -path '*/__pycache__/*' | sort)
[ "${#suites[@]}" -gt 0 ] || { echo "no layer test suites found" >&2; exit 1; }
for t in "${suites[@]}"; do
  echo "== $t"
  if ! (cd "$(dirname "$t")" && PYTHONDONTWRITEBYTECODE=1 python3 "$(basename "$t")"); then
    failed+=("$t")
  fi
done
if [ "${#failed[@]}" -gt 0 ]; then
  printf 'FAILED: %s\n' "${failed[@]}" >&2
  exit 1
fi
echo "all suites passed: tests/ and ${#suites[@]} layer suites"
