#!/usr/bin/env bash
# Runs the add-on's own tests, then every layer test_*.py suite (each from its own folder so it imports the
# module beside it, as the VM run did). Fails if any suite fails or none is found.
# Portable to bash 3.2 (no mapfile). Prints the total number of tests run at the end.
set -euo pipefail
cd "$(dirname "$0")/.."
failed=()
total=0
log=$(mktemp "${TMPDIR:-/tmp}/determinity-tests.XXXXXX")
trap 'rm -f "$log"' EXIT
count() {  # add the "Ran N tests" figure from the last run to the total
  local n
  n=$(sed -n 's/^Ran \([0-9][0-9]*\) tests\{0,1\} in .*/\1/p' "$log" | tail -n 1)
  total=$((total + ${n:-0}))
}
echo "== tests/ (installer, drift check, audit, live check, panic, bypass, attest)"
if ! PYTHONDONTWRITEBYTECODE=1 python3 -I -m unittest discover -s tests 2>&1 | tee "$log"; then failed+=("tests/"); fi
grep -q '^OK' "$log" || { case " ${failed[*]-} " in *" tests/ "*) ;; *) failed+=("tests/");; esac; }
count
suites=()
while IFS= read -r t; do suites+=("$t"); done < <(find layer -name 'test_*.py' -not -path '*/__pycache__/*' | sort)
[ "${#suites[@]}" -gt 0 ] || { echo "no layer test suites found" >&2; exit 1; }
for t in "${suites[@]}"; do
  echo "== $t"
  if ! (cd "$(dirname "$t")" && PYTHONDONTWRITEBYTECODE=1 python3 "$(basename "$t")") >"$log" 2>&1; then
    cat "$log"
    failed+=("$t")
  else
    tail -n 3 "$log"
  fi
  count
done
if [ "${#failed[@]}" -gt 0 ]; then
  printf 'FAILED: %s\n' "${failed[@]}" >&2
  echo "tests run: $total" >&2
  exit 1
fi
echo "all suites passed: tests/ and ${#suites[@]} layer suites, $total tests"
