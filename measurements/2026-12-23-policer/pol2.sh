#!/system/bin/sh
# Стенд 23.12 (не часть модуля): очередь шейпера ТСПУ — в пакетах или в байтах. Имя-приманка в I1 (2,5 Мбит/с), 4 закачки сразу,
# чтобы очередь стояла полной; сегменты 1240 против 500 байт. Очередь в пакетах — задержка у мелких падает вместе с размером.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; V=/data/local/tmp/pol2; OUT=$V/pol2.out; CONF=/data/adb/vpn_tether_warp/warp-2.conf
IF=warp9; TB=2999; PREF=2960; SOCK=/data/local/tmp/amneziawg; EP=${EP:-162.159.192.1:4500}; K=${K:-8}
AWG=$M/bin/awg-arm64; AGO=$M/bin/amneziawg-go-arm64; NQ2=$(ls $M/bin/nfqws2-arm64 $M/bin/nfqws2 2>/dev/null | head -1); C=/system/bin/curl
SRC=$(head -1 $M/warp/i1.txt | tr -d '\r')
mkdir -p $V; chmod 700 $V; [ -d $SOCK ] || mkdir -m 700 $SOCK
i1() { "$NQ2" --intercept=0 --uid=0:3998 --lua-init="I1_NAME='$1' I1_SRC='$SRC'" --lua-init=@"$M/warp/i1gen.lua" 2>&1 | grep -m1 '^<b 0x'; }
wg() {   # I1 jc jmin jmax -> run.wg
    (umask 077; awk -v ep="$EP" -v i1="$1" -v jc="$2" -v jn="$3" -v jx="$4" '/^[ \t]*(#|(Address|DNS|MTU|AllowedIPs)[ \t]*=)/ { next }
        /^[ \t]*I[1-5][ \t]*=/ { next }
        /^[ \t]*Jc[ \t]*=/ { print "Jc = " jc; next }
        /^[ \t]*Jmin[ \t]*=/ { print "Jmin = " jn; next }
        /^[ \t]*Jmax[ \t]*=/ { print "Jmax = " jx; next }
        /^[ \t]*Endpoint[ \t]*=/ { print "Endpoint = " ep; next }
        { print }
        /^[ \t]*\[Interface\]/ { print "I1 = " i1 }
        /^[ \t]*\[Peer\]/ { print "AllowedIPs = 0.0.0.0/0" }' $CONF > $V/run.wg)
}
up() {
    WG_PROCESS_FOREGROUND=1 $AGO $IF > $V/ago.log 2>&1 < /dev/null & AP=$!
    i=0; while [ $i -lt 50 ] && [ ! -S $SOCK/$IF.sock ]; do sleep 0.1; i=$((i + 1)); done
    a=$(sed -n 's/^[ \t]*Address[ \t]*=//p' $CONF | tr ',' '\n' | grep -E '^ *[0-9.]+/' | head -1 | tr -d ' ')
    ip addr add $a dev $IF; ip link set $IF mtu 1280 up; echo 2 > /proc/sys/net/ipv4/conf/$IF/rp_filter
    ip route replace default dev $IF table $TB; ip rule add oif $IF lookup $TB pref $PREF
}
down() {
    ip rule del oif $IF lookup $TB pref $PREF 2>/dev/null; ip route flush table $TB 2>/dev/null
    [ -n "$AP" ] && kill $AP 2>/dev/null; sleep 0.5; ip link del $IF 2>/dev/null; rm -f $V/run.wg $SOCK/$IF.sock; AP=""
}
trap 'down; exit 0' INT TERM HUP
NAME=${NAME:-ya.ru}
start() {   # jc -> 0, рукопожатие есть (i — сколько по 0,2 с)
    x=$(i1 $NAME); [ -n "$x" ] || { echo "$(date +%T)|нет I1" >> $OUT; return 1; }
    up; wg "$x" $1 100 200; $AWG setconf $IF $V/run.wg 2>> $V/ago.log; rm -f $V/run.wg
    ping -I $IF -c 1 -W 1 1.1.1.1 >/dev/null 2>&1 &
    hs=0; i=0
    while [ $i -lt 60 ]; do hs=$($AWG show $IF latest-handshakes 2>/dev/null | awk '{print $2; exit}'); [ "${hs:-0}" -gt 0 ] && return 0; sleep 0.2; i=$((i + 1)); done
    return 1
}
one() {   # advmss
    NAME=${N:-bag.itunes.apple.com}
    if ! start 9; then echo "$(date +%T)|mss $1|HS 0" >> $OUT; down; return; fi
    ip route replace default dev $IF table $TB advmss $1
    p0=$(ping -I $IF -c 8 -i 0.1 -W 1 1.1.1.1 2>/dev/null | sed -n 's/.*time=\([0-9]*\).*/\1/p' | sort -n | tr '\n' ' ')
    a=$(cat /sys/class/net/$IF/statistics/rx_bytes); ap=$(cat /sys/class/net/$IF/statistics/rx_packets); t0=$(date +%s%N)
    P=""; for k in 1 2 3 4; do su 0 -g 3999 -c "$C -s -o /dev/null -m 9 --interface $IF https://proof.ovh.net/files/100Mb.dat" 2>/dev/null & P="$P $!"; done
    sleep 2; ping -I $IF -c 60 -i 0.1 -W 2 1.1.1.1 > $V/pg 2>&1
    b=$(cat /sys/class/net/$IF/statistics/rx_bytes); bp=$(cat /sys/class/net/$IF/statistics/rx_packets); t1=$(date +%s%N); wait $P
    q=$(sed -n 's/.*time=\([0-9]*\).*/\1/p' $V/pg | sort -n); c=$(echo "$q" | wc -l)
    echo "$(date +%T)|mss $1|кбит/с $(( (b - a) * 8000000 / (t1 - t0) ))|средний пакет $(( (b - a) / (bp - ap) ))|RTT до: $p0|под нагрузкой мин/10%/50%/90%/макс: $(echo "$q" | sed -n "1p;$((c / 10 + 1))p;$((c / 2 + 1))p;$((c * 9 / 10))p;${c}p" | tr '\n' ' ')|$(grep -o '[0-9.]*% packet loss' $V/pg)" >> $OUT
    down
}
echo "=== начало $(date '+%d.%m %T'), $(sed -n 's/^net_label=//p' $M/status), $EP" >> $OUT
for r in $(seq 1 $K); do for x in 1240 500; do one $x; done; done
down; echo "=== конец $(date +%T)" >> $OUT
