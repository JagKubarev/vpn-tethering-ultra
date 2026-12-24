#!/bin/sh
# Сборка vtqrace для модуля: NDK (r28), статически, android21. -fwrapv: на armv7 миллисекунды в long переполняются за 25 дней.
# NDK=путь/к/ndk/<версия> sh tools/vtqrace/build.sh  ->  module/bin/vtqrace-arm64, module/bin/vtqrace-arm
set -e
cd "$(dirname "$0")"
T="${NDK:?NDK=путь к NDK}/toolchains/llvm/prebuilt"
T="$T/$(ls "$T" | head -1)/bin"
CC64="$T/aarch64-linux-android21-clang"; CC32="$T/armv7a-linux-androideabi21-clang"
[ -x "$CC64" ] || CC64="$CC64.cmd"; [ -x "$CC32" ] || CC32="$CC32.cmd"
"$CC64" -O2 -fwrapv -s -static -Wall -o ../../module/bin/vtqrace-arm64 vtqrace.c
"$CC32" -O2 -fwrapv -s -static -Wall -o ../../module/bin/vtqrace-arm vtqrace.c
ls -l ../../module/bin/vtqrace-arm64 ../../module/bin/vtqrace-arm
