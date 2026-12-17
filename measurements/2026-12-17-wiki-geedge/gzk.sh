#!/system/bin/sh
# Стенд 17.12 вечер (копия gzj.sh): окно распознавания или число подделок? К молчащим стойкам без окна — v6 без synack
# (2 подделки 0x00000000 с плохим ack), меняется только число кусков ClientHello по порядку:
#   k2 = v6n (midsld, 2 куска; всего пакетов клиента до конца ClientHello 4), k3 (5), k4 (6), k5 (7), k6 (8);
#   j3 — 3 лишних подделки 0x00000000 badsum + v6n (7, по gzj 0/42) — контроль «мёртвого».
# Гипотеза окна (Geedge SCAN_TCP_PAYLOAD_NUM): k5, k6 мертвы как j3. Гипотеза «подделки»: все k как v6n.
# Свой nfqws2 на очереди 212, gid 3981, бит 0x00100000 (не 211/3980/0x08000000 у gzlong.sh); круги gzlong (:27/:57,
# ~30 с) обходим: пасс не начинаем за 40 с до круга и 60 с после.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb
D=${D:-/data/local/tmp/gzk}; O=$D/gzk.txt; mkdir -p $D
W=$(grep '^wan=' $M/status | cut -d= -f2)
CA=/apex/com.android.conscrypt/cacerts
Q=${Q:-212}; G=3981; B=0x00100000; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
N=${N:-4}; H=${H:-rr1---sn-5go7yner.googlevideo.com}
RACKS=${RACKS:-"173.194.151.69 173.194.160.163 173.194.160.161 173.194.164.210 173.194.164.245 173.194.6.133 74.125.104.199 74.125.104.232 74.125.108.101 74.125.110.138 74.125.110.166 74.125.111.117 74.125.111.131 74.125.154.197 74.125.99.101"}
LB=1797494190; LS=1800   # t0 первого круга gzlong и шаг
CB="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"
MK="-o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark $B/$B"
NFQ="-o $W -m connmark --mark $B/$B -m owner --gid-owner $G -p tcp --dport 443 $CB -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
IN="-i $W -m connmark --mark $B/$B -p tcp --sport 443 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -j NFQUEUE --queue-num $Q --queue-bypass"
RT="-m owner --gid-owner $G -j RETURN"
NP=""
clean() {
    [ -n "$NP" ] && kill $NP 2>/dev/null
    iptables -w 2 -t mangle -D POSTROUTING $NFQ 2>/dev/null; iptables -w 2 -t mangle -D PREROUTING $IN 2>/dev/null
    iptables -w 2 -t mangle -D VPN_ZAPRET $RT 2>/dev/null
    iptables -w 2 -t mangle -D OUTPUT $MK 2>/dev/null
    iptables -w 2 -t nat -D OUTPUT -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN 2>/dev/null
    [ -n "$TPD" ] && kill $TPD 2>/dev/null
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
V6N=$(echo "$FULL" | sed "s/ --new --filter-tcp=443 --payload=empty --lua-desync=synack:repeats=2//")
VARS=${VARS:-"k2 k3 k4 k5 k6 j3"}
vargs() {
    case "$1" in
        k2) echo "$V6N" ;;
        k3) echo "$V6N" | sed "s/multisplit:pos=midsld/multisplit:pos=midsld,300/" ;;
        k4) echo "$V6N" | sed "s/multisplit:pos=midsld/multisplit:pos=midsld,300,400/" ;;
        k5) echo "$V6N" | sed "s/multisplit:pos=midsld/multisplit:pos=midsld,250,350,450/" ;;
        k6) echo "$V6N" | sed "s/multisplit:pos=midsld/multisplit:pos=midsld,220,290,360,430/" ;;
        j*) echo "$V6N" | sed "s/--payload=tls_client_hello --lua-desync=/--payload=tls_client_hello --lua-desync=fake:blob=0x00000000:badsum:repeats=${1#j} --lua-desync=/" ;;
    esac
}
echo "wan=$W vars=$VARS host=$H q=$Q g=$G" >> $O
for v in $VARS; do echo "$v: $(vargs $v | sed 's/.*vpn-tether.lua //' | cut -c1-300)" >> $O; done
up() {
    set -f; $NQ $1 > $D/nq.log 2>&1 & NP=$!; set +f
    w=0; while [ $w -lt 30 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/nq.log; do sleep 0.1; w=$((w + 1)); done
    kill -0 $NP 2>/dev/null
}
down() { kill $NP 2>/dev/null; wait $NP 2>/dev/null; NP=""; }
gate() {   # не пересекаться с кругом gzlong
    while :; do
        p=$(( ($(date +%s) - LB) % LS ))
        [ $p -ge 60 ] && [ $p -le $((LS - 40)) ] && return
        sleep 5
    done
}
one() {   # адрес
    $VG $G -c "curl -s -o /dev/null -m 6 --interface $W --capath $CA --resolve $H:443:$1 -w '%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} %{local_port}' https://$H/generate_204; echo \" \$?\"" 2>/dev/null | tr -d '\n'
}
pass() {   # вариант круг
    gate
    up "$(vargs $1)" || { echo "$(date +%T) $2 $1 nfqws2 не встал: $(head -c 300 $D/nq.log)" >> $O; down; return; }
    q0=$(awk -v q=$Q '$1 == q { print $8 }' /proc/net/netfilter/nfnetlink_queue)
    n=0; pids=""
    for ip in $RACKS; do n=$((n + 1)); one $ip > $D/r.$n & pids="$pids $!"; done
    wait $pids
    q1=$(awk -v q=$Q '$1 == q { print $8 }' /proc/net/netfilter/nfnetlink_queue)
    echo "$(date +%T) $2 $1 очередь: пакетов $((q1 - q0))" >> $O
    n=0
    for ip in $RACKS; do n=$((n + 1)); echo "R $2 $1 $ip $(cat $D/r.$n)" >> $O; done
    down
    sleep 3
}
TPD=""
tcpdump -i $W -n -s 96 -U -w $D/gzk.pcap "tcp port 443 and ($(echo $RACKS | sed 's/ / or host /g; s/^/host /'))" 2>/dev/null & TPD=$!
RV=""; for v in $VARS; do RV="$v $RV"; done
k=1
while [ $k -le $N ]; do
    if [ $((k % 2)) -eq 1 ]; then L=$VARS; else L=$RV; fi
    for v in $L; do pass $v $k; done
    k=$((k + 1))
done
echo "готово $(date +%T)" >> $O
