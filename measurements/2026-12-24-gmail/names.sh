#!/system/bin/sh
# Потолок скорости по имени в ClientHello: один сервер Google (dl.google.com), один файл, меняется только имя (SNI), Host — dl.google.com.
# sh names.sh СЕК имя... ; HTTP3=1 — по QUIC. Напрямую: мимо AdGuard и обхода (своя группа 3985, правила снимаются сами)
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; G=3985; T=$1; shift
R1="-t nat OUTPUT -m owner --uid-owner 0 --gid-owner $G -j RETURN"; R2="-t mangle VPN_ZAPRET -m owner --gid-owner $G -j RETURN"
add() { t=$2; c=$3; shift 3; iptables -w 2 -t $t -I $c 1 "$@"; }; del() { t=$2; c=$3; shift 3; iptables -w 2 -t $t -D $c "$@" 2>/dev/null; }
trap 'del $R1; del $R2' EXIT; trap 'exit 1' INT TERM HUP
add $R1; add $R2
IP=${IP:-$(ping -c1 -W2 dl.google.com | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p')}; echo "сервер $IP $(date +%T)"
F=/android/repository/platform-tools-latest-windows.zip; q=""; [ -n "$HTTP3" ] && q=--http3-only
for n in "$@"; do
  o=$($M/bin/vtgid-arm64 $G -c "$C -s -k $q --http1.1 -m $T --connect-timeout 4 -o /dev/null -H 'Host: dl.google.com' --resolve $n:443:$IP -w '%{http_code} %{size_download} %{time_connect} %{time_appconnect} %{time_total} %{exitcode}' https://$n$F" 2>/dev/null)
  echo "$n $o" | awk '{ v = ($6 > $5 && $5 > 0) ? $3 / ($6 - $5) / 1000 : 0; printf "%-40s код %s  %5d КБ  TCP %.2f TLS %.2f  %5d КБ/с  rc %s\n", $1, $2, $3/1000, $4, $5, v, $7 }'
done
