#!/bin/sh
# Сборка vtrace для модуля: NDK (r28), статически, android21.
# NDK=путь/к/ndk/<версия> sh tools/vtrace/build.sh  ->  module/bin/vtrace-arm64, module/bin/vtrace-arm
set -e
cd "$(dirname "$0")"
T="${NDK:?NDK=путь к NDK}/toolchains/llvm/prebuilt"
T="$T/$(ls "$T" | head -1)/bin"
CC64="$T/aarch64-linux-android21-clang"; CC32="$T/armv7a-linux-androideabi21-clang"
[ -x "$CC64" ] || CC64="$CC64.cmd"; [ -x "$CC32" ] || CC32="$CC32.cmd"
"$CC64" -O2 -s -static -Wall -o ../../module/bin/vtrace-arm64 vtrace.c
"$CC32" -O2 -s -static -Wall -o ../../module/bin/vtrace-arm vtrace.c
ls -l ../../module/bin/vtrace-arm64 ../../module/bin/vtrace-arm
