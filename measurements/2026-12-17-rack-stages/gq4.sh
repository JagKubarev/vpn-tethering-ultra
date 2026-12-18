#!/system/bin/sh
# Стенд 17.12 22:30 (копия gq3.sh): QUIC на стойках малого окна с захватом — на каком шаге умирает. raw — имя googlevideo без обхода,
# (открыт ли QUIC к адресу вообще), mod — имя googlevideo через очередь демона (его подделка QUIC). gid 3980.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; G=${G:-3982}; MK=0x08000000
W=$(grep '^wan=' $M/status | cut -d= -f2); D=${D:-/data/local/tmp/gq4}; mkdir -p $D; O=$D/gq4.txt; N=${N:-3}
H=rr1---sn-5go7yner.googlevideo.com; DEC=www.google.com
RACKS=${RACKS:-"173.194.151.69 173.194.160.163 173.194.160.161 173.194.164.210 173.194.164.245 173.194.6.133 74.125.104.199 74.125.104.232 74.125.108.101 74.125.110.138 74.125.110.166 74.125.111.117 74.125.111.131 74.125.154.197 74.125.99.101"}
base() {
    iptables -w 2 -t nat $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j RETURN
    iptables -w 2 -t mangle $1 OUTPUT -o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark $MK/$MK
    iptables -w 2 -t filter $1 VPN_ZAPRET_QUIC -m connmark --mark $MK/$MK -j RETURN 2>/dev/null
    iptables -w 2 -t filter $1 ADGUARD_OUTPUT -m connmark --mark $MK/$MK -j RETURN 2>/dev/null
}
nofake() { iptables -w 2 -t mangle $1 VPN_ZAPRET -m connmark --mark $MK/$MK -j RETURN; }
clean() { nofake -D 2>/dev/null; base -D 2>/dev/null; }
tcpdump -i $W -s 96 -w $D/q.pcap -U "udp port 443" >/dev/null 2>&1 & TP=$!
trap "clean; kill $TP" EXIT; trap "exit 1" INT TERM HUP
base -I; : > $O
one() {   # имя адрес
    $VG $G -c "$C -s -o /dev/null -m 6 --http3-only --interface $W --resolve $1:443:$2 -w '%{http_code} %{time_appconnect} %{local_port}' https://$1/generate_204; echo \" \$?\"" 2>/dev/null | tr -d '\n'
}
pass() {   # вариант круг
    case $1 in raw|dec) nofake -I ;; esac
    nm=$H; [ $1 = dec ] && nm=$DEC
    n=0; pids=""
    for ip in $RACKS; do n=$((n + 1)); one $nm $ip > $D/q.$n & pids="$pids $!"; done
    wait $pids
    n=0; for ip in $RACKS; do n=$((n + 1)); echo "Q $2 $1 $ip $(cat $D/q.$n)" >> $O; done
    case $1 in raw|dec) nofake -D ;; esac
    sleep 3
}
k=1
while [ $k -le $N ]; do
    if [ -n "$VARS" ]; then L=$VARS; elif [ $((k % 2)) -eq 1 ]; then L="raw dec mod"; else L="mod dec raw"; fi
    for v in $L; do pass $v $k; done
    k=$((k + 1))
done
echo "готово $(date +%T)" >> $O
