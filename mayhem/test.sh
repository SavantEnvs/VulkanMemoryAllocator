#!/usr/bin/env bash
# mayhem/test.sh — run the VMA known-answer self-test built by mayhem/build.sh
# (mayhem/tests/vma_selftest.cpp: exact offsets from the TLSF and linear algorithms, out-of-memory
# results, statistics, JSON stats). Upstream's own suite (src/Tests.cpp) needs a Vulkan device.
# Each check prints PASS/FAIL; a missing "SELFTEST DONE" line or fewer checks than expected is a failure.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

EXPECTED=21
RUNNER="$SRC/mayhem/build/vma_selftest"
if [ ! -x "$RUNNER" ]; then
  echo "test runner $RUNNER missing — mayhem/build.sh must build it" >&2
  emit_ctrf vma-selftest 0 "$EXPECTED"
  exit 1
fi

out="$("$RUNNER" 2>&1)"; rc=$?
printf '%s\n' "$out"
passed=$(printf '%s\n' "$out" | grep -c '^PASS ')
failed=$(printf '%s\n' "$out" | grep -c '^FAIL ')
# A run that stopped early (crash, no-op binary) reports its missing checks as failures.
missing=$(( EXPECTED - passed - failed )); [ "$missing" -gt 0 ] || missing=0
failed=$(( failed + missing ))
if ! printf '%s\n' "$out" | grep -q '^SELFTEST DONE failed=0$' || [ "$rc" -ne 0 ]; then
  [ "$failed" -gt 0 ] || failed=1
fi
emit_ctrf vma-selftest "$passed" "$failed"
