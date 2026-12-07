#!/usr/bin/env bash
# mayhem/build.sh — build liquid-dsp (sanitized static lib) + libFuzzer harnesses + standalone
# reproducers, and the upstream autotest suite (normal flags) that mayhem/test.sh runs.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

# Common configure options: static lib only, no host-specific SIMD (the fuzzing host may lack
# AVX), internal FFT (no fftw), no build timestamps.
COMMON_OPTS=(-DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON -DENABLE_SIMD=OFF -DFIND_SIMD=OFF
             -DFIND_FFTW=OFF -DBUILD_EXAMPLES=OFF -DBUILD_BENCHMARKS=OFF -DBUILD_SANDBOX=OFF
             -DENABLE_TIMESTAMPS=OFF -DENABLE_COLOR=OFF)

# Two UBSan checks are relaxed because upstream trips them on every valid frame, which would make
# the frame-sync targets crash on their own seeds:
#  - float-cast-overflow: nco.proto.c NCO(_constrain) casts (theta/2pi)*0xffffffff to uint32_t and
#    float rounding gives 2^32 (flexframesync/ofdm*/dsss* on every frame);
#  - shift-base: gmskframesync.c shifts a negative signed payload byte (payload_byte <<= 1).
# ASan and every other UBSan check stay on and halting.
UBSAN_RELAX="-fno-sanitize=float-cast-overflow,shift-base"
# SanitizerCoverage on the library itself, so the fuzzer sees edges inside liquid-dsp.
COV_FLAGS="-fsanitize=fuzzer-no-link"

# 1) Sanitized library for the harnesses (build/ is gitignored upstream).
cmake -S . -B build/mayhem-fuzz "${COMMON_OPTS[@]}" -DBUILD_AUTOTESTS=OFF \
      -DCMAKE_BUILD_TYPE=None \
      -DCMAKE_C_FLAGS="$SANITIZER_FLAGS $UBSAN_RELAX $COV_FLAGS $DEBUG_FLAGS"
cmake --build build/mayhem-fuzz -j"$MAYHEM_JOBS" --target liquid-static
LIB="$SRC/build/mayhem-fuzz/libliquid.a"
INC=(-I"$SRC/include" -I"$SRC/build/mayhem-fuzz")

# 2) Harnesses: libFuzzer binary + standalone reproducer each.
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o build/mayhem-fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build/mayhem-fuzz/standalone_main.o
for src in "$SRC"/mayhem/harnesses/fuzz_*.c; do
  name=$(basename "$src" .c)
  $CC $SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${INC[@]}" "$src" \
      build/mayhem-fuzz/lsan_off.o "$LIB" -lm -lpthread -lstdc++ -o "/mayhem/$name"
  $CC $SANITIZER_FLAGS $UBSAN_RELAX $COV_FLAGS $DEBUG_FLAGS "${INC[@]}" "$src" build/mayhem-fuzz/standalone_main.o \
      build/mayhem-fuzz/lsan_off.o "$LIB" -lm -lpthread -lstdc++ -o "/mayhem/$name-standalone"
done

# 3) Upstream autotest suite with the project's normal flags.
cmake -S . -B build/mayhem-tests "${COMMON_OPTS[@]}" -DBUILD_AUTOTESTS=ON \
      -DCMAKE_BUILD_TYPE=None -DCMAKE_C_FLAGS="$COVERAGE_FLAGS"
cmake --build build/mayhem-tests -j"$MAYHEM_JOBS" --target xautotest
