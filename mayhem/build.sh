#!/usr/bin/env bash
#
# mayhem/build.sh — build rr's fuzz harnesses and the binary test.sh checks.
#
# rr has no library target: CMake builds one `rr` executable. The fuzz build
# configures upstream CMake with the sanitizer + SanCov flags in mayhem/build-fuzz/,
# builds the `rr` target (all of rr's objects, instrumented), then links each
# harness in mayhem/harnesses/ against those objects. main.cc.o is reused
# with its `main` renamed (it also defines helpers other objects call).
#
# The test build is a second, normal-flags `rr` in mayhem/build-tests/ (gitignored),
# plus gen_trace_seeds, which writes the trace directories test.sh dumps.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Shared configure options: no 32-bit multilib, no upstream test programs
# (they need ptrace + perf counters).
COMMON_OPTS=(-G Ninja -Ddisable32bit=ON -DBUILD_TESTS=OFF -DWILL_RUN_TESTS=OFF)
# The fuzz and AFL builds use upstream's Debug build type: its per-source
# RR_FLAGS are `-DDEBUG -UNDEBUG`, so rr's DEBUG_ASSERTs (src/log.h) stay on
# in the fuzzed code. (Any other build type compiles rr with -DNDEBUG, and
# Release also adds -flto, which breaks ASan module dtors at link.)
# Debug also passes -g3 to src/test/x86/cpuid_loop.S, which upstream assembles
# with GNU as (-fno-integrated-as); keep its debug info at DWARF 3 too.
FUZZ_OPTS=("${COMMON_OPTS[@]}" -DCMAKE_BUILD_TYPE=Debug -DCMAKE_ASM_FLAGS=-gdwarf-3)
# The test build keeps upstream's distro build type (None): normal flags.
TEST_OPTS=("${COMMON_OPTS[@]}" -DCMAKE_BUILD_TYPE=None)

# UBSan's `alignment` check is relaxed (only that one; ASan and the rest of
# UBSan stay on and halting): rr's DWARF reader (src/Dwarf.h DwarfSpan::read)
# loads integers straight from unaligned offsets of the mapped ELF, so every
# well-formed input with debug info aborts on its first .debug_info read.
RELAX_FLAGS="-fno-sanitize=alignment"

# 1) Fuzz build of rr itself: ASan+UBSan, SanCov edges, DWARF 3.
FUZZ_FLAGS="-O1 $SANITIZER_FLAGS $RELAX_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
cmake -S . -B mayhem/build-fuzz "${FUZZ_OPTS[@]}" \
  -DCMAKE_C_FLAGS="$FUZZ_FLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS"
cmake --build mayhem/build-fuzz -j"$MAYHEM_JOBS" --target rr

OBJDIR=mayhem/build-fuzz/CMakeFiles/rr.dir
# Every rr object except main.cc.o, plus main.cc.o with main() renamed.
mapfile -t OBJS < <(find "$OBJDIR" -name '*.o' ! -name 'main.cc.o' | LC_ALL=C sort)
objcopy --redefine-sym main=rr_upstream_main "$OBJDIR/src/main.cc.o" mayhem/build-fuzz/main_nomain.o
LIBS=(/usr/lib/x86_64-linux-gnu/librt.a -ldl -lz mayhem/build-fuzz/libbrotli.a -lzstd -lcapnp -lkj -pthread)
INCS=(-DDEBUG -UNDEBUG -Isrc -Imayhem/build-fuzz -Iinclude -Ithird-party/brotli/include -D__STDC_LIMIT_MACROS -D__STDC_FORMAT_MACROS -D_FILE_OFFSET_BITS=64)

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o mayhem/build-fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o mayhem/build-fuzz/standalone_main.o

for h in fuzz_elf_sources; do
  $CXX -std=c++17 -O1 $SANITIZER_FLAGS $RELAX_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS "${INCS[@]}" \
    -c "mayhem/harnesses/$h.cc" -o "mayhem/build-fuzz/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE -rdynamic \
    "mayhem/build-fuzz/$h.o" mayhem/build-fuzz/lsan_off.o "${OBJS[@]}" mayhem/build-fuzz/main_nomain.o "${LIBS[@]}" \
    -o "/mayhem/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS -rdynamic \
    "mayhem/build-fuzz/$h.o" mayhem/build-fuzz/standalone_main.o mayhem/build-fuzz/lsan_off.o "${OBJS[@]}" mayhem/build-fuzz/main_nomain.o "${LIBS[@]}" \
    -o "/mayhem/$h-standalone"
done

# 2) AFL build for the gdb protocol and trace-dump targets. rr exit()s on
#    malformed gdb packets and on unreadable/unsupported traces, so those are
#    AFL file-input targets (afl: true): rr's objects are rebuilt with
#    afl-clang-fast (ASan+UBSan, DWARF 3) and each harness (its own main(),
#    reads the input file) is linked against them. Run outside afl-fuzz with a
#    file argument, each executes that input once, so it is its own reproducer.
AFL_FLAGS="-O1 $SANITIZER_FLAGS $RELAX_FLAGS $DEBUG_FLAGS"
CC=afl-clang-fast CXX=afl-clang-fast++ cmake -S . -B mayhem/build-afl "${FUZZ_OPTS[@]}" \
  -DCMAKE_C_FLAGS="$AFL_FLAGS" -DCMAKE_CXX_FLAGS="$AFL_FLAGS"
CC=afl-clang-fast CXX=afl-clang-fast++ cmake --build mayhem/build-afl -j"$MAYHEM_JOBS" --target rr
AOBJDIR=mayhem/build-afl/CMakeFiles/rr.dir
mapfile -t AOBJS < <(find "$AOBJDIR" -name '*.o' ! -name 'main.cc.o' | LC_ALL=C sort)
objcopy --redefine-sym main=rr_upstream_main "$AOBJDIR/src/main.cc.o" mayhem/build-afl/main_nomain.o
ALIBS=(/usr/lib/x86_64-linux-gnu/librt.a -ldl -lz mayhem/build-afl/libbrotli.a -lzstd -lcapnp -lkj -pthread)
AINCS=(-DDEBUG -UNDEBUG -Isrc -Imayhem/build-afl -Iinclude -Ithird-party/brotli/include -D__STDC_LIMIT_MACROS -D__STDC_FORMAT_MACROS -D_FILE_OFFSET_BITS=64)
afl-clang-fast++ $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o mayhem/build-afl/lsan_off.o
for h in fuzz_gdb_protocol fuzz_trace_dump; do
  afl-clang-fast++ -std=c++17 $AFL_FLAGS "${AINCS[@]}" \
    -c "mayhem/harnesses/$h.cc" -o "mayhem/build-afl/$h.o"
  afl-clang-fast++ $SANITIZER_FLAGS $DEBUG_FLAGS -rdynamic \
    "mayhem/build-afl/$h.o" mayhem/build-afl/lsan_off.o "${AOBJS[@]}" mayhem/build-afl/main_nomain.o "${ALIBS[@]}" \
    -o "/mayhem/$h"
done

# 3) Normal-flags rr for the functional oracle (mayhem/test.sh).
env -u CFLAGS -u CXXFLAGS -u LDFLAGS cmake -S . -B mayhem/build-tests "${TEST_OPTS[@]}" \
  -DCMAKE_C_FLAGS="-O2 $COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="-O2 $COVERAGE_FLAGS"
cmake --build mayhem/build-tests -j"$MAYHEM_JOBS" --target rr

# Fixture ELF for test.sh (build-id + DWARF), built with normal flags.
$CC -O0 -g -Wl,--build-id -o mayhem/build-tests/hello mayhem/testdata/hello.c

# Trace writer for test.sh's `rr dump` fixtures and fuzz-trace-dump's seeds
# (mayhem/harnesses/gen_trace_seeds.cc): writes trace directories with rr's
# own CompressedWriter + capnp schema, linked against the normal-flags
# objects. TRACE_VERSION is private to src/TraceStream.cc, so it is read
# from there.
TOBJDIR=mayhem/build-tests/CMakeFiles/rr.dir
mapfile -t TOBJS < <(find "$TOBJDIR" -name '*.o' ! -name 'main.cc.o' | LC_ALL=C sort)
objcopy --redefine-sym main=rr_upstream_main "$TOBJDIR/src/main.cc.o" mayhem/build-tests/main_nomain.o
TRACE_VERSION=$(sed -n 's/^#define TRACE_VERSION \([0-9][0-9]*\)$/\1/p' src/TraceStream.cc)
[ -n "$TRACE_VERSION" ] || { echo "TRACE_VERSION not found in src/TraceStream.cc" >&2; exit 1; }
env -u CFLAGS -u CXXFLAGS $CXX -std=c++17 -O1 -g -DRR_TRACE_VERSION="$TRACE_VERSION" \
  -Isrc -Imayhem/build-tests -Iinclude -Ithird-party/brotli/include \
  -D__STDC_LIMIT_MACROS -D__STDC_FORMAT_MACROS -D_FILE_OFFSET_BITS=64 \
  -c mayhem/harnesses/gen_trace_seeds.cc -o mayhem/build-tests/gen_trace_seeds.o
$CXX $COVERAGE_FLAGS -rdynamic mayhem/build-tests/gen_trace_seeds.o "${TOBJS[@]}" mayhem/build-tests/main_nomain.o \
  /usr/lib/x86_64-linux-gnu/librt.a -ldl -lz mayhem/build-tests/libbrotli.a -lzstd -lcapnp -lkj -pthread \
  -o mayhem/build-tests/gen_trace_seeds
