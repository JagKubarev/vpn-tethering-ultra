#!/system/bin/sh
# «У кого порт меньше, тот сервер» (Geedge, session_manager_rte.c): обманет ли ТСПУ порт клиента ниже 443?
# QUIC и TCP с настоящим запрещённым именем и с подставным, с обычного порта и с порта 100–400. Свой gid, мимо очереди модуля.
# lp.sh КРУГОВ
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; G=3987; MK=0x00100000; N=${1:-8}
W=$(grep '^wan=' $M/status | cut -d= -f2); D=/data/local/tmp/lp; mkdir -p $D; rm -f $D/r.*; DEC=www.google.com
rules() {
    iptables -w 2 -t nat $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j RETURN
    iptables -w 2 -t mangle $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark $MK/$MK
    iptables -w 2 -t mangle $1 VPN_ZAPRET -m connmark --mark $MK/$MK -j RETURN
    iptables -w 2 -t filter $1 VPN_ZAPRET_QUIC -m connmark --mark $MK/$MK -j RETURN 2>/dev/null
    iptables -w 2 -t filter $1 ADGUARD_OUTPUT -m connmark --mark $MK/$MK -j RETURN 2>/dev/null
}
trap 'rules -D 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
SRC=$(ip -4 addr show dev $W | sed -n "s/.*inet \([0-9.]*\).*/\1/p" | head -1); rules -I
(busybox timeout 60 tcpdump -ni $W -c 4000 "src host $SRC and dst port 443 and (udp or tcp[13]=2) and src portrange 1-1023" > $D/dump 2>/dev/null) &
ipof() { $VG $G -c "$C -s -m 6 --interface $W -H accept:application/dns-json 'https://1.1.1.1/dns-query?name=$1&type=A'" | grep -oE '"data":"[0-9.]+"' | grep -oE '[0-9.]+' | head -1; }
echo "=== $(date '+%d.%m %T') wan=$W кругов=$N"
# сохраняет ли NAT оператора порт: STUN, ответ в hex (0020 = XOR-MAPPED-ADDRESS, порт после 0001 — XOR 2112)
for p in 300 40000; do
    x=$(printf '\000\001\000\000\041\022\244\102abcdefghijkl' | $VG $G -c "busybox nc -u -w 2 -p $p 162.159.207.0 3478" 2>/dev/null | od -An -tx1 | tr -d ' \n')
    h=$(echo "$x" | sed -n 's/.*00200008000[1]\(....\).*/\1/p'); [ -n "$h" ] && echo "NAT: порт $p снаружи $(( 0x$h ^ 0x2112 ))" || echo "NAT: порт $p — нет ответа ($x)"
done
one() { # метка хост ip имя порты режим
    r=$($VG $G -c "$C -sk -o /dev/null -m 4 $6 --interface host!$SRC --local-port $5 --resolve $4:443:$3 -w '%{http_code} %{local_port} %{time_appconnect}' https://$4/")
    echo "$1 $2 $r" >> $D/r.$1.$2.$7
}
for h in redirector.googlevideo.com youtubei.googleapis.com; do eval "ip_${h%%.*}=\$(ipof $h)"; done
echo "redirector $ip_redirector youtubei $ip_youtubei"
k=0
while [ $k -lt $N ]; do
    lo=$((100 + k * 30)); hi=$((20000 + (RANDOM % 300) * 100))
    for h in redirector.googlevideo.com youtubei.googleapis.com; do
        eval "ip=\$ip_${h%%.*}"; [ -n "$ip" ] || continue
        one quic_имя_обычный  $h $ip $h   $hi-$((hi+20))      --http3-only $k &
        one quic_имя_малый    $h $ip $h   $lo-$((lo+6))       --http3-only $k &
        one quic_под_обычный  $h $ip $DEC $((hi+21))-$((hi+40)) --http3-only $k &
        one quic_под_малый    $h $ip $DEC $((lo+7))-$((lo+13))  --http3-only $k &
        one tcp_имя_обычный   $h $ip $h   $((hi+41))-$((hi+60)) --http1.1 $k &
        one tcp_имя_малый     $h $ip $h   $((lo+14))-$((lo+20)) --http1.1 $k &
    done
    wait; k=$((k + 1))
done
cat $D/r.* | awk '{k=$2" "$1; n[k]++; if($3+0>=100)ok[k]++; if($3+0>=100&&$4+0<1024)l[k]++} END{for(k in n)print k, (ok[k]+0)"/"n[k], "из них с портом <1024:", l[k]+0}' | sort
busybox pkill -f "src portrange 1-1023" ; sleep 0.3; echo "на линии с порта <1024: UDP $(grep -c UDP $D/dump), SYN $(grep -c 'Flags \[S\]' $D/dump)"
