#!/system/bin/sh
# Стенд 23.12 (не часть модуля): растёт ли RTT под потолком 2,5 Мбит/с. cap1/cap4 — приманка bag.itunes.apple.com, 1 и 4 закачки;
# ctl — ya.ru с curl --limit-rate 300k: та же скорость без потолка ТСПУ. RTT как у ctl — полисер, заметно выше — очередь.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; V=/data/local/tmp/pol3; OUT=$V/pol3.out; CONF=/data/adb/vpn_tether_warp/warp-2.conf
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
one() {   # режим
    case $1 in cap*) NAME=bag.itunes.apple.com; lim="" ;; *) NAME=ya.ru; lim="--limit-rate 300k" ;; esac
    if ! start 9; then echo "$(date +%T)|$1|HS 0" >> $OUT; down; return; fi
    ping -I $IF -c 25 -i 0.08 -W 1 1.1.1.1 > $V/p0 2>&1
    P=""; n=1; [ $1 = cap4 ] && n=4
    while [ $n -gt 0 ]; do su 0 -g 3999 -c "$C -s -o /dev/null -m 9 $lim --interface $IF https://proof.ovh.net/files/100Mb.dat" 2>/dev/null & P="$P $!"; n=$((n - 1)); done
    sleep 2; a=$(cat /sys/class/net/$IF/statistics/rx_bytes); s0=$(cut -d' ' -f1 /proc/uptime)
    ping -I $IF -c 70 -i 0.08 -W 1 1.1.1.1 > $V/pg 2>&1
    b=$(cat /sys/class/net/$IF/statistics/rx_bytes); s1=$(cut -d' ' -f1 /proc/uptime); wait $P
    st() { sed -n 's/.*time=\([0-9]*\).*/\1/p' $1 | sort -n | awk '{a[NR]=$1} END {print a[1], a[int(NR/10)+1], a[int(NR/2)+1], a[int(NR*.9)], a[NR]}'; }
    echo "$(date +%T)|$1|Мбит/с $(awk "BEGIN{printf \"%.2f\", ($b-$a)*8/($s1-$s0)/1e6}")|до: $(st $V/p0)|под нагрузкой: $(st $V/pg)|$(grep -o '[0-9.]*% packet loss' $V/pg)" >> $OUT
    down
}
echo "=== начало $(date '+%d.%m %T'), $(sed -n 's/^net_label=//p' $M/status), $EP; RTT мин/10%/50%/90%/макс" >> $OUT
for r in $(seq 1 $K); do for x in cap1 ctl cap4; do one $x; done; done
down; echo "=== конец $(date +%T)" >> $OUT
