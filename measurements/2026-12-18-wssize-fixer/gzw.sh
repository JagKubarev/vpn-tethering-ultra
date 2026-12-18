#!/system/bin/sh
# Стенд 18.12: малое окно на молчащих стойках — наш vt_wssize_ramp против wssize_fixer zapret2 v1.0.9 (wf.lua).
# Основа — gza.sh 17.12: свой nfqws2 на очереди $Q, gid $G, бит 0x08000000 (демон их не считает), curl по адресу стойки
# с именем googlevideo. Варианты: v6 — модуль без окна; rw — vt_wssize_ramp + приёмы v6; wf — wf_fixer + приёмы v6
# (wsize=1:scale=1, как у нас); wf6 — wf_fixer с wsize=1:scale=6 (масштаб из примеров zapret); probe — печать масштаба.
# URL=путь — скорость (до 16 МБ за 10 с, Host dl.google.com); тогда в очередь все исходящие (окно правится в каждом ACK).
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb
D=${D:-/data/local/tmp/gz3}; O=$D/gzw.txt; mkdir -p $D
W=$(grep '^wan=' $M/status | cut -d= -f2)
CA=/apex/com.android.conscrypt/cacerts
Q=${Q:-213}; G=${G:-3982}; VG=$M/bin/vtgid-arm64; NQ=${NQ:-$M/bin/nfqws2-arm64}
N=${N:-4}; H=${H:-rr1---sn-5go7yner.googlevideo.com}
CB="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"; [ -n "$URL" ] && CB=""
MK="-o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000"
NFQ="-o $W -m connmark --mark 0x08000000/0x08000000 -m owner --gid-owner $G -p tcp --dport 443 $CB -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
IN="-i $W -m connmark --mark 0x08000000/0x08000000 -p tcp --sport 443 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -j NFQUEUE --queue-num $Q --queue-bypass"
RT="-m owner --gid-owner $G -j RETURN"
NP=""
clean() {
    [ -n "$NP" ] && kill $NP 2>/dev/null
    iptables -w 2 -t mangle -D POSTROUTING $NFQ 2>/dev/null; iptables -w 2 -t mangle -D PREROUTING $IN 2>/dev/null
    iptables -w 2 -t mangle -D VPN_ZAPRET $RT 2>/dev/null
    iptables -w 2 -t mangle -D OUTPUT $MK 2>/dev/null
    iptables -w 2 -t nat -D OUTPUT -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN 2>/dev/null
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O
grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && { echo "очередь $Q занята" >> $O; exit 1; }
iptables -w 2 -t nat -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN
iptables -w 2 -t mangle -I OUTPUT 1 $MK
iptables -w 2 -t mangle -I VPN_ZAPRET 1 $RT
iptables -w 2 -t mangle -I POSTROUTING 1 $NFQ
iptables -w 2 -t mangle -I PREROUTING 1 $IN
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
FULL=$( ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 "$Q" ) )
[ -n "$FULL" ] || { echo "нет аргументов" >> $O; exit 1; }
HEAD="${FULL%%--filter-tcp*} --lua-init=@$D/wf.lua"
TECH=${FULL#*--payload=tls_client_hello }
RA="--filter-tcp=443 --out-range=a --payload=all"
vargs() {
    case "$1" in
        v6) echo "$FULL" ;;
        rw) echo "$HEAD $RA --lua-desync=vt_wssize_ramp:wsize=1:scale=1 --payload=tls_client_hello $TECH" ;;
        wf) echo "$HEAD $RA --lua-desync=wf_fixer:wsize=1:scale=1 --payload=tls_client_hello $TECH" ;;
        wf6) echo "$HEAD $RA --lua-desync=wf_fixer:wsize=1:scale=6 --payload=tls_client_hello $TECH" ;;
        probe) echo "$HEAD $RA --lua-desync=wf_probe --lua-desync=wf_fixer:wsize=1:scale=1 --lua-desync=wf_probe" ;;
    esac
}
VARS=${VARS:-"v6 rw wf"}
echo "wan=$W vars=$VARS url=$URL racks=$(echo $RACKS | wc -w)" >> $O
for v in $VARS; do echo "$v: $(vargs $v | sed 's/.*vpn-tether.lua //' | cut -c1-400)" >> $O; done
up() {
    set -f; $NQ $1 > $D/nq.log 2>&1 & NP=$!; set +f
    w=0; while [ $w -lt 30 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/nq.log; do sleep 0.1; w=$((w + 1)); done
    kill -0 $NP 2>/dev/null
}
down() { kill $NP 2>/dev/null; wait $NP 2>/dev/null; NP=""; }
one() {   # адрес
    [ -n "$URL" ] && { $VG $G -c "curl -s -k -o /dev/null -m 10 -r 0-16777215 --interface $W --resolve $H:443:$1 -H 'Host: dl.google.com' -w '%{http_code} %{time_appconnect} %{time_starttransfer} %{size_download} %{speed_download}' https://$H$URL; echo \" \$?\"" 2>/dev/null | tr -d '\n'; return; }
    $VG $G -c "curl -s -o /dev/null -m 6 --interface $W --capath $CA --resolve $H:443:$1 -w '%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} %{local_port}' https://$H/generate_204; echo \" \$?\"" 2>/dev/null | tr -d '\n'
}
pass() {   # вариант круг
    up "$(vargs $1)" || { echo "$(date +%T) $2 $1 nfqws2 не встал: $(head -c 300 $D/nq.log)" >> $O; down; return; }
    n=0; pids=""
    if [ -n "$URL" ]; then
        for ip in $RACKS; do n=$((n + 1)); one $ip > $D/r.$n; done
    else
        for ip in $RACKS; do n=$((n + 1)); one $ip > $D/r.$n & pids="$pids $!"; done
        wait $pids
    fi
    echo "$(date +%T) $2 $1 ошибок lua: $(grep -c -i 'error\|attempt to' $D/nq.log)" >> $O
    [ "$1" = probe ] && grep wf_probe $D/nq.log | head -12 >> $O
    n=0
    for ip in $RACKS; do n=$((n + 1)); echo "R $2 $1 $ip $(cat $D/r.$n)" >> $O; done
    down
    sleep 3
}
RV=""; for v in $VARS; do RV="$v $RV"; done
k=1
while [ $k -le $N ]; do
    if [ $((k % 2)) -eq 1 ]; then L=$VARS; else L=$RV; fi
    for v in $L; do pass $v $k; done
    k=$((k + 1))
done
echo "готово $(date +%T)" >> $O
