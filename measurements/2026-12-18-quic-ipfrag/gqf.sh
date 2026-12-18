#!/system/bin/sh
# Стенд 18.12: QUIC на молчащих стойках — помогает ли IP-фрагментация Initial (перепроверка 05.11 «ipfrag2 0/6»).
# Свой nfqws2 на очереди $Q, curl --http3-only от gid $G (connmark 0x08000000): мимо очереди демона (VPN_ZAPRET), мимо
# отказа QUIC стойкам (VPN_YT_RAMPQ), мёртвых фронтов (VPN_YT_FRONT), QUIC-блока и AdGuard. Варианты (имя / приём):
#   dec — www.google.com, без приёмов; fk — googlevideo, подделка Initial Google ×8 (как демон);
#   ifN — googlevideo, Initial IP-фрагментами (send:ipfrag, позиция N от начала UDP) вместо оригинала;
#   idN — www.google.com + фрагменты; fifN — подделка ×8 + фрагменты.
# CTL=имя — вместо стоек один адрес по DNS (проверка, проходят ли фрагменты вообще).
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; NQ=${NQ:-$M/bin/nfqws2-arm64}
G=${G:-3982}; Q=${Q:-213}; MK=0x08000000; N=${N:-2}
W=$(grep '^wan=' $M/status | cut -d= -f2); D=${D:-/data/local/tmp/gqf}; mkdir -p $D; O=$D/gqf.txt
H=rr1---sn-5go7yner.googlevideo.com; DEC=www.google.com
CM="-m connmark --mark $MK/$MK"
NFQ="-o $W $CM -p udp --dport 443 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:20 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
base() {
    iptables -w 2 -t nat $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j RETURN
    iptables -w 2 -t mangle $1 OUTPUT -o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark $MK/$MK
    iptables -w 2 -t mangle $1 VPN_ZAPRET $CM -j RETURN
    iptables -w 2 -t mangle $1 POSTROUTING $NFQ
    for c in VPN_ZAPRET_QUIC ADGUARD_OUTPUT VPN_YT_RAMPQ VPN_YT_FRONT VPN_QUIC_BLOCK; do iptables -w 2 -t filter $1 $c $CM -j RETURN 2>/dev/null; done
}
NP=""
clean() { [ -n "$NP" ] && kill $NP 2>/dev/null; base -D 2>/dev/null; }
trap clean EXIT; trap "exit 1" INT TERM HUP
: > $O
grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && { echo "очередь $Q занята" >> $O; exit 1; }
base -I
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
FULL=$( ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 "$Q" ) )
HEAD=${FULL%%--filter-tcp*}
U="--filter-udp=443 --filter-l7=quic --payload=quic_initial"
FK="--lua-desync=fake:blob=quic_google:ip_autottl=-2,3-20:repeats=8"
vargs() {
    case "$1" in
        dec) echo "$HEAD $U --lua-desync=pass" ;;
        fk) echo "$HEAD $U $FK" ;;
        if*) echo "$HEAD $U --lua-desync=send:ipfrag:ipfrag_pos_udp=${1#if} --lua-desync=drop" ;;
        id*) echo "$HEAD $U --lua-desync=send:ipfrag:ipfrag_pos_udp=${1#id} --lua-desync=drop" ;;
        fif*) echo "$HEAD $U $FK --lua-desync=send:ipfrag:ipfrag_pos_udp=${1#fif} --lua-desync=drop" ;;
    esac
}
name() { case "$1" in dec|id*) echo $DEC ;; *) echo $H ;; esac; }
up() {
    set -f; $NQ $1 > $D/nq.log 2>&1 & NP=$!; set +f
    w=0; while [ $w -lt 30 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/nq.log; do sleep 0.1; w=$((w + 1)); done
    kill -0 $NP 2>/dev/null
}
down() { kill $NP 2>/dev/null; wait $NP 2>/dev/null; NP=""; }
one() {   # имя адрес|-
    r=""; [ "$2" != - ] && r="--resolve $1:443:$2"
    $VG $G -c "$C -s -o /dev/null -m 6 --http3-only --interface $W $r -w '%{http_code} %{time_appconnect} %{remote_ip}' https://$1/generate_204; echo \" \$?\"" 2>/dev/null | tr -d '\n'
}
VARS=${VARS:-"dec fk if8 id8 fif8"}
echo "wan=$W vars=$VARS ctl=$CTL racks=$(echo $RACKS | wc -w)" >> $O
pass() {
    up "$(vargs $1)" || { echo "$(date +%T) $2 $1 nfqws2 не встал: $(head -c 300 $D/nq.log)" >> $O; down; return; }
    q0=$(awk -v q=$Q '$1 == q { print $8 }' /proc/net/netfilter/nfnetlink_queue)
    if [ -n "$CTL" ]; then
        nm=$CTL; [ $1 = fk ] || [ "${1#if}" != "$1" ] || [ "${1#fif}" != "$1" ] || nm=$CTL
        echo "Q $2 $1 ctl $(one $nm -)" >> $O
    else
        nm=$(name $1); n=0; pids=""
        for ip in $RACKS; do n=$((n + 1)); one $nm $ip > $D/q.$n & pids="$pids $!"; done
        wait $pids
        n=0; for ip in $RACKS; do n=$((n + 1)); echo "Q $2 $1 $ip $(cat $D/q.$n)" >> $O; done
    fi
    q1=$(awk -v q=$Q '$1 == q { print $8 }' /proc/net/netfilter/nfnetlink_queue)
    echo "$(date +%T) $2 $1 очередь $((q1 - q0)) ошибок lua $(grep -ci 'error\|attempt to' $D/nq.log)" >> $O
    down; sleep 2
}
RV=""; for v in $VARS; do RV="$v $RV"; done
k=1
while [ $k -le $N ]; do
    if [ $((k % 2)) -eq 1 ]; then L=$VARS; else L=$RV; fi
    for v in $L; do pass $v $k; done
    k=$((k + 1))
done
echo "готово $(date +%T)" >> $O
