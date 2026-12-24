#!/system/bin/sh
# Instagram (uid 10613) целиком в WARP -> свой сервер и мимо AdGuard, СЕК; правила снимаются сами. Плюс чьи соединения к 57.144.74.3/.141
D=/data/local/tmp/igcap; U=10613
RN="-p tcp ! --dport 53 -m owner --uid-owner $U -j RETURN"; RM="-m owner --uid-owner $U -j VPN_WARP_SET"
trap 'while iptables -w 2 -t mangle -D VPN_WARP_OUT $RM 2>/dev/null; do :; done; while iptables -w 2 -t nat -D ADGUARD_OUTPUT $RN 2>/dev/null; do :; done' EXIT; trap 'exit 1' INT TERM HUP
n=$(iptables -t mangle -S VPN_WARP_OUT | grep '^-A' | grep -n 'ctstate NEW -j RETURN' | cut -d: -f1); [ -n "$n" ] || n=0
iptables -w 2 -t mangle -I VPN_WARP_OUT $((n+1)) $RM; date +%T > $D/t3; : > $D/who
e=$(( $(date +%s) + ${1:-1800} )); while [ $(date +%s) -lt $e ]; do
 iptables -w 2 -t nat -C ADGUARD_OUTPUT $RN 2>/dev/null || iptables -w 2 -t nat -I ADGUARD_OUTPUT 1 $RN
 iptables -w 2 -t mangle -C VPN_WARP_OUT $RM 2>/dev/null || iptables -w 2 -t mangle -I VPN_WARP_OUT $((n+1)) $RM
 ss -tnpe 2>/dev/null | grep -E '57\.144\.|157\.240\.|31\.13\.' | awk '{u="root"; for(i=6;i<=NF;i++) if($i~/^uid:/) u=$i; print $5, u, $6}' | cut -c1-110 >> $D/who; sleep 0.4; done
