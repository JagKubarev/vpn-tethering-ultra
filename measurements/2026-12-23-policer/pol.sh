#!/system/bin/sh
# Стенд 23.12 (не часть модуля): потолок скорости WARP при имени-приманке в I1 — полисер или шейпер.
# Рывок в первую секунду и ровный RTT = полисер (ведро); потолок сразу и RTT растёт = шейпер (очередь).
# Свой amneziawg-go на warp9, рабочий WARP не трогает. По образцу ep8.sh/pk.sh.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; V=/data/local/tmp/pol; OUT=$V/pol.out; CONF=/data/adb/vpn_tether_warp/warp-2.conf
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
rx() { cat /sys/class/net/$IF/statistics/rx_bytes; }
one() {   # имя
    NAME=$1
    if ! start 9; then echo "$(date +%T)|$NAME|HS 0" >> $OUT; down; return; fi
    p0=$(ping -I $IF -c 6 -i 0.2 -W 1 1.1.1.1 2>/dev/null | sed -n 's/.*time=\([0-9.]*\).*/\1/p' | tr '\n' ' ')
    ping -I $IF -c 34 -i 0.2 -W 2 1.1.1.1 > $V/pg 2>&1 &
    su 0 -g 3999 -c "$C -s -o /dev/null -m 7 --interface $IF -w '%{http_code} %{time_starttransfer} %{speed_download}' https://proof.ovh.net/files/100Mb.dat" > $V/cu 2>/dev/null & CP=$!
    a=$(rx); l=""; n=0
    while [ $n -lt 28 ]; do sleep 0.25; b=$(rx); l="$l $(((b - a) / 1024))"; a=$b; n=$((n + 1)); done
    wait $CP; sleep 0.5
    echo "$(date +%T)|$NAME|curl $(cat $V/cu)|КБ за ~0,25 с:$l" >> $OUT
    echo "   RTT до: $p0" >> $OUT
    echo "   RTT под нагрузкой: $(sed -n 's/.*time=\([0-9.]*\).*/\1/p' $V/pg | cut -d. -f1 | tr '\n' ' ') $(grep -o '[0-9.]*% packet loss' $V/pg)" >> $OUT
    down
}
echo "=== начало $(date '+%d.%m %T'), $(sed -n 's/^net_label=//p' $M/status), $EP" >> $OUT
for r in $(seq 1 $K); do for x in ${NAMES:-bag.itunes.apple.com ya.ru}; do one $x; done; done
down; echo "=== конец $(date +%T)" >> $OUT
