#!/system/bin/sh
# Стенд 17.12 (не часть модуля): присланный юзером «нерабочий» конфиг AWG на отдельном warp9 (как tws.sh 12.12).
# Маршрут только для сокетов, привязанных к warp9 (ip rule oif, таблица 2999) — телефон и раздачу не трогает.
# Вариант: адрес:порт режим_I1 (conf — как в конфиге, sip — наш sip_pair, none — без I1) [jc jmin jmax]
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; V=/data/local/tmp/nw; OUT=$V/nw.out; CONF=${CONF:-$V/u.conf}; RUN=$V/run.wg
IF=warp9; TB=2999; PREF=2960; SOCK=/data/local/tmp/amneziawg
AWG=$(ls $M/bin/awg-arm64 $M/bin/awg 2>/dev/null | head -1); AGO=$(ls $M/bin/amneziawg-go-arm64 $M/bin/amneziawg-go 2>/dev/null | head -1)
C=/system/bin/curl; K=${K:-3}
wgfile() {   # ep mode jc jmin jmax
    (umask 077; awk -v ep="$1" -v md="$2" -v jc="$3" -v jn="$4" -v jx="$5" -v sip="$M/warp/sip-pair.txt" '
        /^[ \t]*(#|(Address|DNS|MTU|AllowedIPs)[ \t]*=)/ { next }
        md == "sip" && /^[ \t]*\[Interface\]/ { print; while ((getline l < sip) > 0) print l; close(sip); next }
        md != "conf" && /^[ \t]*I[1-5][ \t]*=/ { next }
        jc != "" && /^[ \t]*Jc[ \t]*=/ { print "Jc = " jc; next }
        jn != "" && /^[ \t]*Jmin[ \t]*=/ { print "Jmin = " jn; next }
        jx != "" && /^[ \t]*Jmax[ \t]*=/ { print "Jmax = " jx; next }
        /^[ \t]*Endpoint[ \t]*=/ { print "Endpoint = " ep; next }
        { print }
        /^[ \t]*\[Peer\]/ { print "AllowedIPs = 0.0.0.0/0" }' "$CONF" > "$RUN")
}
up() {
    [ -d $SOCK ] || mkdir -m 700 $SOCK
    WG_PROCESS_FOREGROUND=1 $AGO $IF > $V/ago.log 2>&1 < /dev/null & AP=$!
    i=0; while [ $i -lt 50 ] && [ ! -S $SOCK/$IF.sock ]; do sleep 0.1; i=$((i + 1)); done
    [ -S $SOCK/$IF.sock ] || { echo "amneziawg-go не запустился"; kill $AP 2>/dev/null; exit 1; }
    ip addr add 172.16.0.2/32 dev $IF; ip link set $IF mtu 1280 up
    echo 2 > /proc/sys/net/ipv4/conf/$IF/rp_filter
    ip route replace default dev $IF table $TB
    ip rule add oif $IF lookup $TB pref $PREF
}
down() {
    ip rule del oif $IF lookup $TB pref $PREF 2>/dev/null; ip route flush table $TB 2>/dev/null
    [ -n "$AP" ] && kill $AP 2>/dev/null; sleep 0.5; ip link del $IF 2>/dev/null; rm -f $RUN $SOCK/$IF.sock
}
trap 'down; exit 0' INT TERM
one() {   # ep mode [jc jmin jmax]
    local hs=0 i=0 meta colo wo pl cf
    for pk in $($AWG show $IF peers 2>/dev/null); do $AWG set $IF peer "$pk" remove; done
    wgfile "$@"; $AWG setconf $IF $RUN 2>> $V/ago.log || echo "setconf ошибка" >> $OUT; rm -f $RUN
    ping -I $IF -c 1 -W 1 1.1.1.1 >/dev/null 2>&1 &
    while [ $i -lt ${HW:-30} ]; do
        hs=$($AWG show $IF latest-handshakes 2>/dev/null | awk '{print $2; exit}')
        [ "${hs:-0}" -gt 0 ] && break; sleep 0.2; i=$((i + 1))
    done
    if [ "${hs:-0}" -eq 0 ]; then echo "$(date +%T)|$1|$2 ${3:+jc$3/$4-$5}|нет рукопожатия за $((${HW:-30} / 5)) с|||" >> $OUT; return; fi
    meta=$(su 0 -g 3999 -c "$C -s -m 5 --interface $IF https://speed.cloudflare.com/cdn-cgi/trace" 2>/dev/null)
    colo=$(echo "$meta" | sed -n 's/^colo=//p'); wo=$(echo "$meta" | sed -n 's/^warp=//p')
    pl=$(ping -I $IF -c 10 -i 0.3 -W 1 1.1.1.1 2>/dev/null | awk '/icmp_seq/ { s = $0; sub(/.*icmp_seq=/, "", s); sub(/ .*/, "", s); got[s + 0] = 1; t = $0; sub(/.*time=/, "", t); sub(/ .*/, "", t); sum += t; n++ }
        END { tl = 0; for (k = 10; k >= 1 && !got[k]; k--) tl++; printf "%d/10 %s хвост%d", n, (n ? int(sum / n) "мс" : "-"), tl }')
    cf=$(su 0 -g 3999 -c "$C -s -o /dev/null -m 6 --interface $IF -w '%{speed_download}' 'https://speed.cloudflare.com/__down?bytes=20000000'" 2>/dev/null)
    echo "$(date +%T)|$1|$2 ${3:+jc$3/$4-$5}|рукопожатие $((i * 2 / 10)).$((i * 2 % 10)) с|${colo:--} warp=${wo:--}|$pl|cf $(( ${cf%%.*} / 125000 )) Мбит/с" >> $OUT
}
up
echo "=== начало $(date '+%d.%m %T'), конфиг ${CONF##*/}, wan $(sed -n 's/^wan=//p;s/^net_label=/сеть /p' $M/status | tr '\n' ' ')" >> $OUT
for r in $(seq 1 $K); do
    if [ -n "$VARS" ]; then for v in $VARS; do one $(echo "$v" | tr , " "); done; continue; fi
    one 8.39.214.8:891 conf
    one 8.39.214.8:4500 conf
    one 8.39.214.8:2408 conf
    one 162.159.192.1:891 conf
    one 8.39.214.8:891 sip
    one 8.39.214.8:891 none
    one 8.39.214.8:891 conf 0 0 0
done
down; echo "=== конец $(date '+%T')" >> $OUT
