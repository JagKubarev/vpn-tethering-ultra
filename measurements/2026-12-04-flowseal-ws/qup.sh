#!/system/bin/sh
# 04.12: QUIC на YOTA — без обхода, наша подделка Initial, quic_upgrade (Flowseal, MIT), обе. Очередь 209, gid 3986.
M=/data/adb/modules/vpn-to-hotspot-usb
D=/data/local/tmp/vtsim; O=$D/qup.txt
W=$(grep '^wan=' $M/status | cut -d= -f2)
Q=209; G=3986; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64; QC=$M/bin/curl
N=${N:-4}
H=${H:-"cloudflare-quic.com www.google.com www.youtube.com i.ytimg.com youtubei.googleapis.com discord.com www.facebook.com"}
V=${V:-"none ours up upfake"}
CB="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"
MK="-o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000"
NFQ="-o $W -m connmark --mark 0x08000000/0x08000000 -p udp --dport 443 $CB -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
ACC="-o $W -m owner --uid-owner 0 --gid-owner $G -p udp --dport 443 -j ACCEPT"
# подделки nfqws2 (метка 0x40000000) — мимо REJECT UDP 443 у AdGuard (ADGUARD_OUTPUT)
ACF="-o $W -m mark --mark 0x40000000/0x40000000 -p udp --dport 443 -j ACCEPT"
NP=""
clean() {
    [ -n "$NP" ] && kill $NP 2>/dev/null
    iptables -w 2 -t mangle -D POSTROUTING $NFQ 2>/dev/null
    iptables -w 2 -t mangle -D VPN_ZAPRET -m connmark --mark 0x08000000/0x08000000 -j RETURN 2>/dev/null
    iptables -w 2 -t mangle -D OUTPUT $MK 2>/dev/null
    iptables -w 2 -D OUTPUT $ACC 2>/dev/null
    iptables -w 2 -D OUTPUT $ACF 2>/dev/null
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O
iptables -w 2 -I OUTPUT 1 $ACC
iptables -w 2 -I OUTPUT 1 $ACF
iptables -w 2 -t mangle -I OUTPUT 1 $MK
iptables -w 2 -t mangle -I VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN
iptables -w 2 -t mangle -I POSTROUTING 1 $NFQ
ipof() { $VG $G -c "curl -s -m 6 -H accept:application/dns-json 'https://1.1.1.1/dns-query?name=$1&type=A'" | grep -oE '"data":"[0-9.]+"' | head -1 | grep -oE '[0-9.]+'; }
: > $D/qup.ips; for h in $H; do ip=$(ipof $h); [ -n "$ip" ] && echo "$h $ip" >> $D/qup.ips; done
cat $D/qup.ips >> $O; echo "варианты: $V" >> $O
B=$( ZAPRET2_DIR="$M/zapret2"; . $M/lib/zapret.sh; zapret2_scan_quic_args vt_soft_crck_v6 $Q )
QP=$( ZAPRET2_DIR="$M/zapret2"; . $M/lib/zapret.sh; zapret2_strat_load $M/zapret2/strategies/vt_soft_crck_v6.conf; echo "$Z2_QUIC" )
BASE=${B%"$QP"}
echo "основа: $BASE" | cut -c1-300 >> $O; echo "наша: $QP" >> $O
L="--filter-udp=443 --filter-l7=quic --payload=quic_initial"
args() {
    case "$1" in
        ours) echo "$B" ;;
        up) echo "$BASE --lua-init=@$D/quic-upgrade.lua $L --lua-desync=quic_upgrade" ;;
        upfake) echo "$BASE --lua-init=@$D/quic-upgrade.lua $L --lua-desync=fake:blob=quic_google:repeats=5 --lua-desync=quic_upgrade" ;;
    esac
}
up() {
    set -f; $NQ $1 > $D/qup-nq.log 2>&1 & NP=$!; set +f
    i=0; while [ $i -lt 30 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/qup-nq.log; do sleep 0.1; i=$((i + 1)); done
    kill -0 $NP 2>/dev/null
}
down() { [ -n "$NP" ] && { kill $NP 2>/dev/null; wait $NP 2>/dev/null; }; NP=""; }
one() { $VG $G -c "$QC -s -k -o /dev/null -m 6 --http3-only --interface $W --resolve $1:443:$2 -w '%{http_code} %{time_appconnect}' https://$1/; echo \" \$?\"" 2>/dev/null | tr -d '\n'; }
pass() {
    if [ "$1" != none ]; then up "$(args $1)" || { echo "$(date +%T) $2 $1 nfqws2 не встал: $(head -c 300 $D/qup-nq.log)" >> $O; down; return; }; fi
    n=0; pids=""
    while read -r h ip; do n=$((n + 1)); one $h $ip > $D/qu.$n & pids="$pids $!"; done < $D/qup.ips
    wait $pids
    [ "$1" != none ] && echo "$(date +%T) $2 $1 отказов sendto: $(grep -c 'not permitted' $D/qup-nq.log)" >> $O
    n=0
    while read -r h ip; do n=$((n + 1)); echo "$(date +%T) $2 $1 $h $ip $(cat $D/qu.$n)" >> $O; done < $D/qup.ips
    down; sleep 2
}
k=1
while [ $k -le $N ]; do
    set -- $V; s=$(( (k - 1) % $# )); while [ $s -gt 0 ]; do x=$1; shift; set -- "$@" "$x"; s=$((s - 1)); done
    for v in "$@"; do pass $v $k; done
    k=$((k + 1))
done
grep -iE 'error|invalid|not exist|fail' $D/qup-nq.log | head -3 >> $O
echo "готово $(date +%T)" >> $O
