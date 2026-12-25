#!/system/bin/sh
# Запускают ли сбой Meta запросы с открытым именем: раз в ~2 с по 2 TCP и 2 QUIC через обход; igprov.sh quic|tcp|none — на 12-й с 12 запросов мимо обхода
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; V=$M/bin/vtgid-arm64; C=$M/bin/curl; H=scontent-hel3-1.cdninstagram.com
O="-m owner --uid-owner 0 --gid-owner"
rul() { for g in 3986 3983; do $I -t nat $1 OUTPUT $O $g -j RETURN; $I $1 OUTPUT $O $g -p udp --dport 443 -j ACCEPT; done; $I -t nat $1 OUTPUT $O 3996 -p tcp -j RETURN; $I -t mangle $1 VPN_ZAPRET $O 3983 -j RETURN; }
trap 'rul -D 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP; rul -I
p() { o=$($V $2 -c "$C -sk -o /dev/null -m 3 $5 --resolve $3:443:$4 -w '%{time_appconnect}' https://$3/favicon.ico" 2>/dev/null); echo "P $s $1 $4 $o"; }
t0=$(date +%s); b=0; echo "НАЧАЛО $(date +%T) $1"
while s=$(( $(date +%s)-t0 )); [ $s -lt 66 ]; do w=""
 if [ $b = 0 ] && [ $s -ge 12 ] && [ "$1" != none ]; then b=1; [ $1 = quic ] && x=--http3-only || x=""; k=0; echo "B $s открытые $1"
  while [ $k -lt 6 ]; do k=$((k+1)); for a in 31.13.72.53 57.144.74.192; do p open 3983 $H $a "$x" & w="$w $!"; done; done; fi
 for a in 31.13.72.53 57.144.74.192; do p tcp 3996 $H $a "" & w="$w $!"; p quic 3986 $H $a --http3-only & w="$w $!"; done
 p google 3996 www.google.com 142.251.150.4 "" & w="$w $!"; wait $w; sleep 1; done; echo "КОНЕЦ $(date +%T)"
