#!/system/bin/sh
# Стенд 19.12: молчащие по TLS/TCP адреса Google через tpws (zapret v72.13, bol-van) — разрез записи TLS (tlsrec), чего
# пакетный nfqws2 не умеет. tpws как SOCKS на 127.0.0.1:$PORT от gid $G; его соединения — с битом 0x08000000 (демон их не
# считает) и мимо очереди демона (VPN_ZAPRET RETURN по gid): только приёмы tpws.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; D=/data/local/tmp/tpw; O=$D/gzt.txt
G=${G:-3982}; PORT=${PORT:-10808}; N=${N:-2}; H=${H:-www.google.com}
W=$(grep '^wan=' $M/status | cut -d= -f2); CA=/apex/com.android.conscrypt/cacerts
IPS=${IPS:-"142.251.155.119 172.217.114.4 172.217.116.4 142.251.155.4"}
I="iptables -w 2 -t mangle"
MK="-o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000"
RT="-m owner --gid-owner $G -j RETURN"
TP=""
clean() { [ -n "$TP" ] && kill $TP 2>/dev/null; $I -D VPN_ZAPRET $RT 2>/dev/null; $I -D OUTPUT $MK 2>/dev/null; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O; $I -I OUTPUT 1 $MK; $I -I VPN_ZAPRET 1 $RT
targs() {
    case "$1" in
        plain) echo "" ;;
        rec) echo "--tlsrec=sniext" ;;
        rec1) echo "--tlsrec=1" ;;
        recs) echo "--tlsrec=sniext --split-pos=1,midsld" ;;
        recd) echo "--tlsrec=sniext --split-pos=1,midsld --disorder" ;;
        dis) echo "--split-pos=1,midsld --disorder" ;;
        oob) echo "--split-pos=1 --oob" ;;
    esac
}
VARS=${VARS:-"plain rec rec1 recs recd dis oob"}
echo "wan=$W vars=$VARS $(date +%T)" >> $O
k=1
while [ $k -le $N ]; do
    for v in $VARS; do
        $VG $G -c "exec $D/tpws --uid=0:$G --socks --bind-addr=127.0.0.1 --port=$PORT --bind-iface4=$W $(targs $v)" > $D/tp.log 2>&1 & TP=$!
        sleep 1
        kill -0 $TP 2>/dev/null || { echo "$v: tpws не встал $(head -c 200 $D/tp.log)" >> $O; TP=""; continue; }
        n=0; pids=""
        for ip in $IPS; do n=$((n + 1)); $C -s -o /dev/null -m 8 --socks5 127.0.0.1:$PORT --capath $CA --resolve $H:443:$ip -w '%{http_code} %{time_appconnect}' https://$H/generate_204 > $D/r.$n 2>/dev/null & pids="$pids $!"; done
        wait $pids
        n=0; for ip in $IPS; do n=$((n + 1)); echo "R $k $v $ip $(cat $D/r.$n)" >> $O; done
        kill $TP 2>/dev/null; wait $TP 2>/dev/null; TP=""; sleep 1
    done
    k=$((k + 1))
done
echo "готово $(date +%T)" >> $O
