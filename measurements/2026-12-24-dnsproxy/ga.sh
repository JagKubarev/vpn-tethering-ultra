# ga.sh СЕКУНД — 8.8.8.8 и 8.8.4.4 рядом (мимо обхода, группа 3998): TCP 443 (соединился ли), TLS, DNS по UDP, пинг
M=/data/adb/modules/vpn-to-hotspot-usb; VG=$(ls $M/bin/vtgid-arm* | head -n 1); C=/system/bin/curl; [ -x $C ] || C=$M/bin/curl; e=$(($(date +%s)+$1)); cd /data/local/tmp/vtpair; rm -f a.*
one() { r=$($VG 3998 -c "$C -s -o /dev/null -m 3 -w '%{time_connect} %{time_appconnect}' https://$1/"); set -- $1 $r; c=-; [ "$2" != 0.000000 ] && c=T; [ "$3" != 0.000000 ] && c=+; echo "$c" >> a.$1; ping -c 1 -W 1 $1 >/dev/null 2>&1 && echo + >> a.p.$1 || echo - >> a.p.$1; }
date +%T; while [ $(date +%s) -lt $e ]; do one 8.8.8.8 & one 8.8.4.4 & wait; sleep 0.5; done; date +%T
for a in 8.8.8.8 8.8.4.4; do echo "$a TLS (+ прошёл, T только TCP, - нет TCP): $(cat a.$a | tr -d '\n')"; echo "$a пинг: $(cat a.p.$a | tr -d '\n')"; done; rm -f a.*
