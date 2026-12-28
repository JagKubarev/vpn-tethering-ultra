#!/bin/sh
# Сборка module/bin/usque-arm (armv7): в релизах usque её нет. Исходник — тег v4.2.1 (6aa03fc). Правки:
# - регистрация через новый адрес API (прежний на YOTA не отвечает, 27.12);
# - GOOS=linux, как у vtfox (android/arm без NDK Go не собирает), поэтому DNS из dns_android.go и каталог сертификатов Android включаем
#   сами: без них регистрация не находила адрес API (28.12, MT6580).
# Нужны git и Go 1.26.3+.
# build.sh КАТАЛОГ — куда склонировать исходник
[ -n "$1" ] || { echo "usage: build.sh DIR"; exit 1; }
out="$(cd "$(dirname "$0")/../../module/bin" && pwd)/usque-arm"
[ -d "$1/.git" ] || git clone -q --depth 1 -b v4.2.1 https://github.com/Diniboy1123/usque.git "$1" || exit 1
cd "$1" || exit 1
git checkout -q -- internal/consts.go
case "$(git rev-parse HEAD)" in 6aa03fc*) ;; *) echo "не v4.2.1"; exit 1 ;; esac
sed -i 's#"https://api\.cloudflareclient\.com"#"https://api.devices.cloudflare.com"#' internal/consts.go
[ "$(grep -c 'api.devices.cloudflare.com' internal/consts.go)" = 1 ] || { echo "адрес API не нашёлся"; exit 1; }
sed '/^\/\/go:build/d; /^\/\/ +build/d' dns_android.go > vt_dns.go
printf 'package main\n\nimport "os"\n\nfunc init() {\n\tif os.Getenv("SSL_CERT_DIR") == "" {\n\t\tos.Setenv("SSL_CERT_DIR", "/system/etc/security/cacerts")\n\t}\n}\n' > vt_ca.go
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 ${GO:-go} build -trimpath -buildvcs=false \
    -ldflags '-s -w -buildid= -X github.com/Diniboy1123/usque/cmd.version=4.2.1' -o "$out" . || exit 1
sha256sum "$out"
