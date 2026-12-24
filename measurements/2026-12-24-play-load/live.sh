#!/system/bin/sh
# Правка вживую без перезапуска модуля: копия nfqws2 модуля + профиль gvt1; через неё — TCP 443 приложения Play (uid) и гонки TCP. sh live.sh СЕК
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/plb; W=$(grep '^wan=' $M/status | cut -d= -f2); I="iptables -w 2 -t mangle"; PU=10134; RG=${RG:-3993}; Q=270; NP=""
clean() { trap '' INT TERM HUP; for o in "--uid-owner $PU" "--gid-owner $RG"; do $I -D VPN_ZAPRET -o $W -p tcp --dport 443 -m owner $o -j VPN_T_PL; done; $I -F VPN_T_PL; $I -X VPN_T_PL; [ -n "$NP" ] && kill $NP; }
trap 'clean 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
for p in $(pidof nfqws2-arm64); do tr '\0' '\n' < /proc/$p/cmdline | grep -qx -e '--qnum=200' && A=$(tr '\0' ' ' < /proc/$p/cmdline); done
R="--filter-tcp=443 --ipset=/data/local/tmp/vpn_tether_ytramp.list --out-range"; case "$A" in *"$R"*) ;; *) echo "нет профиля стоек"; exit 1 ;; esac
N="--filter-tcp=443 --ipset=/data/local/tmp/vpn_tether_ytramp.list --hostlist-domains=gvt1.com --out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1 --payload=tls_client_hello --lua-desync=fake:blob=vt_v6_stun:tcp_ts=-10000:fool=fool_nots --lua-desync=fake:blob=vt_v6_stun:tcp_ack=-66000 --lua-desync=multisplit:pos=midsld --new"
A=$(echo "$A" | sed "s/--qnum=200/--qnum=$Q/; s#$R#$N $R#"); set -f; $A > $D/nq.live 2>&1 & NP=$!; set +f; sleep 1.2; kill -0 $NP || { tail -n 3 $D/nq.live; exit 1; }
$I -N VPN_T_PL; $I -A VPN_T_PL -m mark --mark 0x40000000/0x40000000 -j RETURN; $I -A VPN_T_PL -m connmark --mark 0x1000000/0x1000000 -j MARK --set-xmark 0x1000000/0x1000000
$I -A VPN_T_PL -j NFQUEUE --queue-num $Q --queue-bypass
n=$($I -S VPN_ZAPRET | grep '^-A' | grep -n 'mark 0x40000000/0x40000000 -j RETURN' | cut -d: -f1)
for o in "--uid-owner $PU" "--gid-owner $RG"; do $I -I VPN_ZAPRET $((n+1)) -o $W -p tcp --dport 443 -m owner $o -j VPN_T_PL || exit 1; done
echo "включено $(date +%T)"; e=$(( $(date +%s) + $1 )); while [ $(date +%s) -lt $e ] && kill -0 $NP 2>/dev/null; do sleep 2; done; $I -L VPN_T_PL -nvx | tail -n 1; echo "снято $(date +%T)"
