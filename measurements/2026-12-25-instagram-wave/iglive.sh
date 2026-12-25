#!/system/bin/sh
# Живут ли установленные соединения к Meta: одно соединение, 40 запросов с паузой ~0,3 с; TCP и QUIC через обход. iglive.sh КРУГОВ
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; O="-m owner --uid-owner 0 --gid-owner 3981"; H=scontent-hel3-1.cdninstagram.com
l() { $I -t nat $1 OUTPUT $O -j RETURN; $I $1 OUTPUT $O -p udp --dport 443 -j ACCEPT; }
trap 'l -D' EXIT; trap 'exit 1' INT TERM HUP; l -I
u=""; i=0; while [ $i -lt 40 ]; do i=$((i+1)); u="$u -o /dev/null https://$H/favicon.ico"; done
g() { o=$($M/bin/vtgid-arm64 3981 -c "$M/bin/curl -sk $3 -m 4 --rate 200/m --resolve $H:443:$2 -w '%{num_connects}/%{exitcode}/%{time_total} ' $u" 2>/dev/null); echo "L $1 $2 $o"; }
n=0; while [ $n -lt ${1:-3} ]; do n=$((n+1)); w=""; for a in 31.13.72.53 157.240.205.63 57.144.74.192; do for k in 1 2 3; do g tcp $a "" & w="$w $!"; g quic $a --http3-only & w="$w $!"; done; done; wait $w; done; echo "ВРЕМЯ $(date +%T)"
