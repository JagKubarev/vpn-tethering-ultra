#!/bin/sh
# Сборка module/bin/vtfox-arm64 и vtfox-arm. Нужен Go 1.26+; на Windows — из Git Bash.
cd "$(dirname "$0")" || exit 1
for a in arm64 arm; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$a GOARM=7 ${GO:-go} build -trimpath -buildvcs=false -ldflags '-s -w -buildid=' -o "../../module/bin/vtfox-$a" . || exit 1
done
sha256sum ../../module/bin/vtfox-arm64 ../../module/bin/vtfox-arm
