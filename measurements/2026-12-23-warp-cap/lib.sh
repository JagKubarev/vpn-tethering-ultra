# Общее для two.sh и flood.sh (стенд 23.12, не часть модуля): свои туннели warp8 и warp9, живые warp0/warp1 не трогаем
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; V=/data/local/tmp/tw; SOCK=/data/local/tmp/amneziawg; EP=${EP:-162.159.192.1:1701}
AWG=$M/bin/awg-arm64; AGO=$M/bin/amneziawg-go-arm64; NQ2=$(ls $M/bin/nfqws2-arm64 $M/bin/nfqws2 2>/dev/null | head -1)
SRC=$(head -1 $M/warp/i1.txt | tr -d '\r'); mkdir -p $V; chmod 700 $V; [ -d $SOCK ] || mkdir -m 700 $SOCK
CAP=bag.itunes.apple.com; FREE=ya.ru
conf() { [ $1 = 9 ] && echo /data/adb/vpn_tether_warp/warp-2.conf || echo /data/adb/vpn_tether_warp/warp-3.conf; }
i1() { "$NQ2" --intercept=0 --uid=0:3998 --lua-init="I1_NAME='$1' I1_SRC='$SRC'" --lua-init=@"$M/warp/i1gen.lua" 2>&1 | grep -m1 '^<b 0x'; }
up() {   # номер имя -> 0, рукопожатие есть
    IF=warp$1; CF=$(conf $1); SIPF=""; if [ $2 = sip_pair ]; then x=sip; SIPF=$M/warp/sip-pair.txt; else x=$(i1 $2); fi; [ -n "$x" ] || return 1
    WG_PROCESS_FOREGROUND=1 $AGO $IF > $V/ago$1.log 2>&1 < /dev/null & echo $! > $V/pid$1
    i=0; while [ $i -lt 50 ] && [ ! -S $SOCK/$IF.sock ]; do sleep 0.1; i=$((i + 1)); done
    a=$(sed -n 's/^[ \t]*Address[ \t]*=//p' $CF | tr ',' '\n' | grep -E '^ *[0-9.]+/' | head -1 | tr -d ' \r')
    ip addr add $a dev $IF; ip link set $IF mtu 1280 up; echo 2 > /proc/sys/net/ipv4/conf/$IF/rp_filter
    ip route replace default dev $IF table 299$1; ip rule add oif $IF lookup 299$1 pref 296$1
    (umask 077; eval "e=\${EP$1:-$EP}"; awk -v ep="$e" -v i1="$x" -v sip="$SIPF" '/^[ \t]*(#|(Address|DNS|MTU|AllowedIPs)[ \t]*=)/ { next } /^[ \t]*I[1-5][ \t]*=/ { next }
        /^[ \t]*Jc[ \t]*=/ { print "Jc = 9"; next } /^[ \t]*Jmin[ \t]*=/ { print "Jmin = 100"; next } /^[ \t]*Jmax[ \t]*=/ { print "Jmax = 200"; next }
        /^[ \t]*Endpoint[ \t]*=/ { print "Endpoint = " ep; next } { print }
        /^[ \t]*\[Interface\]/ { if (sip == "") print "I1 = " i1; else while ((getline l < sip) > 0) print l } /^[ \t]*\[Peer\]/ { print "AllowedIPs = 0.0.0.0/0" }' $CF > $V/r$1.wg)
    $AWG setconf $IF $V/r$1.wg 2>> $V/ago$1.log; rm -f $V/r$1.wg
    ping -I $IF -c 1 -W 1 1.1.1.1 >/dev/null 2>&1 &
    i=0; while [ $i -lt 40 ]; do hs=$($AWG show $IF latest-handshakes 2>/dev/null | awk '{print $2; exit}'); [ "${hs:-0}" -gt 0 ] && return 0; sleep 0.2; i=$((i + 1)); done
    return 1
}
down() { for n in ${1:-8 9}; do ip rule del oif warp$n lookup 299$n pref 296$n 2>/dev/null; ip route flush table 299$n 2>/dev/null
    [ -s $V/pid$n ] && kill $(cat $V/pid$n) 2>/dev/null; rm -f $V/pid$n; sleep 0.3; ip link del warp$n 2>/dev/null; rm -f $V/r$n.wg $SOCK/warp$n.sock; done; }
trap 'down; exit 0' INT TERM HUP
rx() { cat /sys/class/net/warp$1/statistics/rx_bytes 2>/dev/null || echo 0; }
st() { sed -n 's/.*time=\([0-9]*\).*/\1/p' $1 | sort -n | awk '{a[NR]=$1} END {if(NR)print a[int(NR/10)+1]"/"a[int(NR/2)+1]"/"a[int(NR*.9)]; else print "-"}'; }
