#!/system/bin/sh
# Стенд 16.12 днём (не часть модуля): скорость MASQUE по QUIC (UDP) на разных портах там, где связь плохая.
# Основа — tmqspd.sh (12.12): второй usque (тот же аккаунт, -s apteka.ru как у модуля) на warp8 со своей таблицей,
# трафик телефона и рабочий warp0 не трогает. Варианты: main — рабочий warp0 (как есть), uNNN — второй usque на UDP NNN.
# На вариант: подъём, RTT (3 запроса trace), Cloudflare 5 МБ и OVH 10 МБ (curl -m 12, мимо AdGuard: группа 3999).
#   sh mqp.sh [КРУГОВ]   итог /data/local/tmp/vtsim/mqp.out
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; V=/data/local/tmp/vtsim; OUT=${OUT:-$V/mqp.out}; mkdir -p $V
ROUNDS=${1:-3}
IPT=$(command -v iptables); IP=$(command -v ip); WAN=$(sed -n 's/^wan=//p' $M/status | head -1)
C=$M/bin/curl; [ -x $C ] || C=curl; VG=$M/bin/vtgid-arm64
IF=warp8; TB=2998; PREF=2961; D8=$V/mq8
VARS=${VARS:-"main u443 u500 u1701 u4500 u4443 u8443 u8095 u2408"}
UP=""
stop_mq() { [ -n "$UP" ] && kill $UP 2>/dev/null; sleep 0.5; [ -n "$UP" ] && kill -9 $UP 2>/dev/null; UP=""; $IP link del $IF 2>/dev/null; }
finish() {
    stop_mq
    $IP rule del oif $IF lookup $TB pref $PREF 2>/dev/null; $IP route flush table $TB 2>/dev/null
    rm -rf $D8; echo "=== конец $(date '+%d.%m %T')" >> $OUT; exit 0
}
trap finish INT TERM HUP
A4=$(sed -n 's/.*"ipv4"[[:space:]]*:[[:space:]]*"\([0-9.]*\)".*/\1/p' /data/adb/vpn_tether_warp/masque.json | head -1)
mkdir -p $D8; cp /data/adb/vpn_tether_warp/masque.json $D8/config.json
cp /data/local/tmp/vpn_tether_mq/usque $D8/usque; chown -R 1000:1000 $D8; chmod 700 $D8
$IP rule add oif $IF lookup $TB pref $PREF
echo "=== начало $(date '+%d.%m %T'), wan $WAN, кругов $ROUNDS, рабочий: $(sed -n 's/^warp_mq_via=//p' $M/status)" >> $OUT
echo "# круг|время|вариант|подъём с|узел|RTT мс (3)|CF Мбит/с|OVH Мбит/с" >> $OUT
g() { su 0 -g 3999 -c "$*" 2>/dev/null; }
mbit() { awk -v b="$1" 'BEGIN {printf "%.1f", b * 8 / 1000000}'; }
meas() {   # интерфейс -> RTT|CF|OVH
    rt=""
    for k in 1 2 3; do
        t=$(g "$C -s -o /dev/null -m 4 --interface $1 -w '%{time_connect}' https://1.1.1.1/cdn-cgi/trace")
        rt="$rt$(awk -v t="${t:-0}" 'BEGIN {printf "%d", t * 1000}') "
    done
    c=$(g "$C -s -o /dev/null -m 12 --interface $1 -w '%{speed_download}' 'https://speed.cloudflare.com/__down?bytes=5000000'")
    o=$(g "$C -s -o /dev/null -m 12 --interface $1 -w '%{speed_download}' 'https://proof.ovh.net/files/10Mb.dat'")
    echo "${rt% }|$(mbit ${c:-0})|$(mbit ${o:-0})"
}
r=0
while [ $r -lt $ROUNDS ]; do
  r=$((r + 1))
  [ "$(sed -n 's/^wan=//p' $M/status | head -1)" = "$WAN" ] || { echo "сменилась сеть" >> $OUT; break; }
  for v in $(echo "$VARS" | tr ' ' '\n' | awk -v seed="$(date +%s)" 'BEGIN{srand(seed)} {print rand() " " $0}' | sort -n | cut -d' ' -f2); do
    if [ $v = main ]; then
        t=$(g "$C -s -m 5 --interface warp0 https://1.1.1.1/cdn-cgi/trace" | sed -n 's/^colo=//p')
        echo "$r|$(date +%T)|main|-|${t:--}|$(meas warp0)" >> $OUT; continue
    fi
    p=${v#u}
    $IP tuntap add dev $IF mode tun user 1000
    $VG 3999 1000 3003,3999 -c "exec $D8/usque nativetun -c $D8/config.json -n $IF -I -m 1280 -P $p -s apteka.ru > $D8/usque.log 2>&1" < /dev/null > /dev/null 2>&1 &
    UP=$!
    $IP addr add $A4/32 dev $IF; $IP link set $IF mtu 1280 up; echo 2 > /proc/sys/net/ipv4/conf/$IF/rp_filter
    $IP route replace default dev $IF table $TB
    i=0; t=""
    while [ $i -lt 15 ] && [ -z "$t" ]; do
        t=$(g "$C -s -m 2 --interface $IF https://1.1.1.1/cdn-cgi/trace" | sed -n 's/^colo=//p')
        i=$((i + 1))
    done
    if [ -n "$t" ]; then echo "$r|$(date +%T)|$v|$i|$t|$(meas $IF)" >> $OUT
    else echo "$r|$(date +%T)|$v|нет|-|-|0|0|$(tail -1 $D8/usque.log | cut -c1-100)" >> $OUT; fi
    stop_mq
  done
done
finish
