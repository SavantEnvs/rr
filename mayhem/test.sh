#!/usr/bin/env bash
#
# mayhem/test.sh — known-answer checks on the normal-flags rr that build.sh
# built in mayhem/build-tests/.
#
# rr's own test suite (src/test, ctest) records and replays real processes,
# which needs ptrace and hardware performance counters that a container
# doesn't have, so it can't run here. These checks exercise the commands that
# work without a tracee, on a fixture ELF build.sh compiles from
# mayhem/testdata/hello.c, and compare their output with known values:
#   - `rr buildid` reports the same build-id as readelf;
#   - `rr explicit-sources` lists the fixture's sources (hello.c, the
#     header it includes) and its compilation directory;
#   - `rr --version` / `rr help` print the expected text;
#   - `rr buildid` on a non-ELF prints nothing.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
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

RR="$SRC/mayhem/build-tests/bin/rr"
FIX="$SRC/mayhem/build-tests/hello"
GEN="$SRC/mayhem/build-tests/gen_trace_seeds"
for f in "$RR" "$FIX" "$GEN"; do
  if [ ! -x "$f" ]; then
    echo "missing $f — mayhem/build.sh should have built it" >&2
    emit_ctrf "rr-cli" 0 1
    exit 1
  fi
done

passed=0 failed=0
check() {  # check <name> <command...>
  local name="$1"; shift
  if "$@"; then echo "PASS $name"; passed=$((passed + 1));
  else echo "FAIL $name"; failed=$((failed + 1)); fi
}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/rr-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

t_buildid() {
  local want got
  want=$(readelf -n "$FIX" | sed -n 's/.*Build ID: *\([0-9a-f]*\).*/\1/p')
  got=$(echo "$FIX" | "$RR" buildid)
  [ -n "$want" ] && [ "$got" = "$want" ]
}
t_buildid_nonelf() {
  printf 'not an elf file\n' > "$WORK/notelf"
  local got
  got=$(echo "$WORK/notelf" | "$RR" buildid)
  [ -z "$got" ] && [ "$(echo "$FIX" | "$RR" buildid | wc -c)" -eq 41 ]
}
t_sources() {
  (cd "$WORK" && "$RR" explicit-sources "$FIX") > "$WORK/sources.json" || return 1
  local bid
  bid=$(readelf -n "$FIX" | sed -n 's/.*Build ID: *\([0-9a-f]*\).*/\1/p')
  python3 - "$WORK/sources.json" "$SRC/mayhem/testdata" "$FIX" "$bid" <<'PY'
import json, sys, os
d = json.load(open(sys.argv[1]))
td, fix, bid = os.path.realpath(sys.argv[2]), sys.argv[3], sys.argv[4]
assert d["relevant_binaries"] == [bid], d
assert d["loaded_elf_binaries"] == [fix], d
assert d["comp_dir_substitutions"] == {} and d["dwos"] == [], d
paths = sorted(p for v in d["files"].values() for p in v)
want = sorted([os.path.join(td, "hello.c"), os.path.join(td, "hello_util.h")])
assert [os.path.realpath(p) for p in paths] == want, (paths, want)
PY
}
t_version() {
  "$RR" --version | grep -qx 'rr version 5\.10\.0.*'
}
t_help() {
  local out
  out=$("$RR" help 2>&1)
  for c in record replay dump buildid explicit-sources ps traceinfo; do
    grep -qw -- "$c" <<<"$out" || return 1
  done
}

# rr's trace reader (rr dump): gen_trace_seeds writes a trace directory with
# rr's own CompressedWriter + capnp schema (task events, syscall / signal /
# flush frames, mmaps, raw-data records with holes, a syscallbuf flush), and
# the dump must match mayhem/testdata/trace_dump.golden exactly (trace dir
# replaced by TRACE). Every value in the golden is one gen_trace_seeds wrote.
t_dump_golden() {
  "$GEN" "$WORK/trace" x86_64 || return 1
  "$RR" dump -b -m -p -e "$WORK/trace" > "$WORK/dump.txt" || return 1
  sed "s|$WORK/trace|TRACE|g" "$WORK/dump.txt" | diff -u "$SRC/mayhem/testdata/trace_dump.golden" -
}
t_dump_aarch64() {
  "$GEN" "$WORK/a64" aarch64 || return 1
  local out
  out=$("$RR" dump "$WORK/a64") || return 1
  [ "$(grep -c '^{$' <<<"$out")" -eq 2 ] &&
    grep -q "event:\`SYSCALL: write' (state:EXITING_SYSCALL) tid:200, ticks:0" <<<"$out" &&
    grep -q 'sp:0x101f pc:0x1020 pstate:0x1021' <<<"$out" &&
    grep -q "event:\`EXIT' tid:200, ticks:5" <<<"$out"
}
t_dump_bad_version() {
  "$GEN" "$WORK/bad" empty || return 1
  printf '1\n' > "$WORK/bad/version"
  local out rc
  out=$("$RR" dump "$WORK/bad" 2>&1); rc=$?
  [ "$rc" -eq 65 ] && grep -q 'has an incompatible version 1; expected' <<<"$out"
}

check buildid-matches-readelf t_buildid
check buildid-nonelf-empty t_buildid_nonelf
check explicit-sources-lists-fixture t_sources
check version-string t_version
check help-lists-commands t_help
check dump-trace-matches-golden t_dump_golden
check dump-aarch64-trace t_dump_aarch64
check dump-rejects-bad-version t_dump_bad_version

emit_ctrf "rr-cli" "$passed" "$failed"
