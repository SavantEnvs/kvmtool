#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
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

# kvmtool's upstream tests (tests/boot, tests/pit, tests/kernel) boot real guests
# and need /dev/kvm, which the build/grading sandbox lacks.  This suite runs:
#  * mayhem/bin/kvmtool_selftest (mayhem/harnesses/selftest.c, built by build.sh
#    with upstream's normal flags): known-answer checks of PCI config space,
#    virtio-pci/virtio-mmio registers, the 8250 UART, the CMOS RTC and the
#    disk-image read path, each printing PASS/FAIL;
#  * the upstream ./lkvm binary: version string and `lkvm run` option parsing
#    (error messages and the echoed, parsed configuration).
passed=0; failed=0
ok()   { echo "PASS $1"; passed=$((passed + 1)); }
bad()  { echo "FAIL $1"; failed=$((failed + 1)); }

ST="$SRC/mayhem/bin/kvmtool_selftest"
LKVM="$SRC/lkvm"
for bin in "$ST" "$LKVM"; do
  [ -x "$bin" ] || { echo "missing $bin (mayhem/build.sh builds it)" >&2; emit_ctrf kvmtool-selftest 0 1; exit 1; }
done

work=$(mktemp -d "${TMPDIR:-/tmp}/kvmtool-test.XXXXXX")
trap 'rm -rf "$work"' EXIT

# Raw disk image: sector i is filled with byte i (the self-test checks sector 3).
for i in 0 1 2 3 4 5 6 7; do
  head -c 512 /dev/zero | tr '\0' "\\$(printf '%03o' "$i")"
done > "$work/disk.img"

# Self-test: count its PASS/FAIL lines; a mode that prints nothing counts as a failure.
for mode in pci mmio "disk $work/disk.img"; do
  # shellcheck disable=SC2086
  out=$("$ST" $mode 2>&1); rc=$?
  echo "$out"
  p=$(grep -c '^PASS ' <<<"$out"); f=$(grep -c '^FAIL ' <<<"$out")
  passed=$((passed + p)); failed=$((failed + f))
  if [ "$p" -eq 0 ] || { [ "$rc" -ne 0 ] && [ "$f" -eq 0 ]; }; then bad "selftest_${mode%% *}_ran"; fi
done

# lkvm CLI.
out=$(HOME="$work" "$LKVM" version 2>&1)
if grep -Eq '^kvm tool [0-9]+\.[0-9]+' <<<"$out"; then ok lkvm_version; else bad "lkvm_version: $out"; fi

out=$(HOME="$work" "$LKVM" run -m abc 2>&1); rc=$?
if [ "$rc" -ne 0 ] && grep -q 'Invalid memory specifier: abc' <<<"$out"; then ok lkvm_run_bad_mem; else bad "lkvm_run_bad_mem: rc=$rc $out"; fi

out=$(HOME="$work" "$LKVM" run --virtio-transport bogus 2>&1)
if grep -q 'virtio-transport: unknown type "bogus"' <<<"$out"; then ok lkvm_run_bad_transport; else bad "lkvm_run_bad_transport: $out"; fi

# A valid command line parses fully and is echoed back before kvm__init fails (no /dev/kvm).
out=$(HOME="$work" "$LKVM" run -m 512 -c 1 --name t1 -k "$work/nonexistent" 2>&1)
if grep -q -- "-m 512 -c 1 --name t1" <<<"$out"; then ok lkvm_run_parsed_config; else bad "lkvm_run_parsed_config: $out"; fi

emit_ctrf kvmtool-selftest "$passed" "$failed"
