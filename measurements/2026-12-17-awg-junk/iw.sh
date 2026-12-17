#!/system/bin/sh
# Стенд 17.12 (не часть модуля): имя в I1 — сайты на Cloudflare (совет из ТГ) против apteka.ru и bag.itunes.apple.com.
# warp9 + свой amneziawg-go, конфиг warp-2 (свободен: демон на MASQUE), Endpoint 162.159.192.1:4500, Jc 6 (7 пакетов
# перед рукопожатием — по замеру 17.12 хватает всем I1). I1 — свежий на каждую попытку, как у демона (nfqws2 + i1gen.lua).
# Свежий amneziawg-go на каждую попытку: ТСПУ решает по началу потока. Маршрут только для сокетов warp9.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; V=/data/local/tmp/iw; OUT=$V/iw.out; CONF=/data/adb/vpn_tether_warp/warp-2.conf
IF=warp9; TB=2999; PREF=2960; SOCK=/data/local/tmp/amneziawg; EP=${EP:-162.159.192.1:4500}; K=${K:-4}
AWG=$M/bin/awg-arm64; AGO=$M/bin/amneziawg-go-arm64; NQ2=$(ls $M/bin/nfqws2-arm64 $M/bin/nfqws2 2>/dev/null | head -1); C=/system/bin/curl
NAMES=${NAMES:-"apteka.ru samsungsds.com nist.gov vimeo.com iana.org bag.itunes.apple.com"}
SRC=$(head -1 $M/warp/i1.txt | tr -d '\r')
mkdir -p $V; chmod 700 $V; [ -d $SOCK ] || mkdir -m 700 $SOCK
i1() { "$NQ2" --intercept=0 --uid=0:3998 --lua-init="I1_NAME='$1' I1_SRC='$SRC'" --lua-init=@"$M/warp/i1gen.lua" 2>&1 | grep -m1 '^<b 0x'; }
wg() {   # I1 -> run.wg
    (umask 077; awk -v ep="$EP" -v i1="$1" '/^[ \t]*(#|(Address|DNS|MTU|AllowedIPs)[ \t]*=)/ { next }
        /^[ \t]*I[1-5][ \t]*=/ { next }
        /^[ \t]*Jc[ \t]*=/ { print "Jc = 6"; next }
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
trap 'down; exit 0' INT TERM
sp() { su 0 -g 3999 -c "$C -s -o /dev/null -m 8 --interface $IF -w '%{speed_download}' '$1'" 2>/dev/null; }
one() {
    local n=$1 x hs=0 i=0 meta colo wo pl cf ovh
    x=$(i1 $n); [ -n "$x" ] || { echo "$(date +%T)|$n|нет I1|||" >> $OUT; return; }
    up; wg "$x"; $AWG setconf $IF $V/run.wg 2>> $V/ago.log; rm -f $V/run.wg
    ping -I $IF -c 1 -W 1 1.1.1.1 >/dev/null 2>&1 &
    while [ $i -lt 60 ]; do hs=$($AWG show $IF latest-handshakes 2>/dev/null | awk '{print $2; exit}'); [ "${hs:-0}" -gt 0 ] && break; sleep 0.2; i=$((i + 1)); done
    if [ "${hs:-0}" -eq 0 ]; then echo "$(date +%T)|$n|нет рукопожатия за 12 с|||" >> $OUT; down; return; fi
    meta=$(su 0 -g 3999 -c "$C -s -m 5 --interface $IF https://speed.cloudflare.com/cdn-cgi/trace" 2>/dev/null)
    colo=$(echo "$meta" | sed -n 's/^colo=//p'); wo=$(echo "$meta" | sed -n 's/^warp=//p')
    pl=$(ping -I $IF -c 10 -i 0.3 -W 1 1.1.1.1 2>/dev/null | awk '/icmp_seq/ { t = $0; sub(/.*time=/, "", t); sub(/ .*/, "", t); s += t; n++ } END { printf "%d/10 %s", n, (n ? int(s / n) "мс" : "-") }')
    cf=$(sp 'https://speed.cloudflare.com/__down?bytes=25000000'); ovh=$(sp 'https://proof.ovh.net/files/10Mb.dat')
    echo "$(date +%T)|$n|рукопожатие $((i * 2 / 10)).$((i * 2 % 10)) с|${colo:--} warp=${wo:--}|$pl|cf $(( ${cf%%.*} / 125000 ))|ovh $(( ${ovh%%.*} / 125000 ))" >> $OUT
    down
}
echo "=== начало $(date '+%d.%m %T'), $(sed -n 's/^net_label=//p' $M/status), $EP, Jc 6, I1 свежий на попытку; Мбит/с" >> $OUT
for r in $(seq 1 $K); do for n in $NAMES; do one $n; done; done
echo "=== конец $(date '+%T')" >> $OUT
