#!/usr/bin/env bash
# mayhem/build.sh — build the VulkanMemoryAllocator fuzz harnesses and the functional self-test.
#
# VMA is a single header (include/vk_mem_alloc.h); each harness is one translation unit that defines
# VMA_IMPLEMENTATION, so compiling the harness with $SANITIZER_FLAGS instruments the whole library.
# The only dependency is the Vulkan headers (apt libvulkan-dev, installed by mayhem/Dockerfile);
# nothing is fetched, so the build re-runs offline.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
B="$SRC/mayhem/build"   # gitignored (mayhem/.gitignore)
mkdir -p "$B"

CXXSTD="-std=c++17"
INC="-I$SRC/include -I$SRC/mayhem/harnesses"
# VMA_ASSERT is assert(): kept enabled (no -DNDEBUG), the harnesses obey the asserted API contract.
FUZZ_CXXFLAGS="$CXXSTD -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $INC"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

build_harness() {
    local name="$1"
    # The fuzzer binary is compiled with $LIB_FUZZING_ENGINE so the header-only library gets SanCov
    # coverage; the standalone reproducer is a separate compile without it.
    $CXX $FUZZ_CXXFLAGS $LIB_FUZZING_ENGINE "$SRC/mayhem/harnesses/$name.cpp" "$B/lsan_off.o" -o "$SRC/$name"
    $CXX $FUZZ_CXXFLAGS -c "$SRC/mayhem/harnesses/$name.cpp" -o "$B/$name.o"
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/$name.o" "$B/standalone_main.o" "$B/lsan_off.o" -o "$SRC/$name-standalone"
}

pids=()
build_harness fuzz_virtual_block & pids+=($!)
build_harness fuzz_allocator & pids+=($!)
# Functional self-test: the project's NORMAL flags (no sanitizers), run by mayhem/test.sh.
$CXX $CXXSTD -O2 $COVERAGE_FLAGS $INC "$SRC/mayhem/tests/vma_selftest.cpp" -o "$B/vma_selftest" & pids+=($!)
for p in "${pids[@]}"; do wait "$p"; done
echo "built: $SRC/fuzz_virtual_block $SRC/fuzz_allocator (+ -standalone) $B/vma_selftest"
