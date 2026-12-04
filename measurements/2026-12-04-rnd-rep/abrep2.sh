#!/system/bin/sh
# Стенд 04.12: A/B стратегий nfqws2, по кругу, каждый круг — свежий nfqws2 (как подбор), очередь 209, gid 3986.
# 04.12 вечер: + фронты YouTube и счётчик пакетов очереди (id_sequence) на каждый проход — ловить «весь круг 000».
# Порядок в паре чередуется (позиция «первой» не на одной стратегии). Пишем код, время и rc каждого curl.
M=/data/adb/modules/vpn-to-hotspot-usb
D=/data/local/tmp/vtsim; O=$D/abrep2.txt
W=$(grep '^wan=' $M/status | cut -d= -f2)
CA=/apex/com.android.conscrypt/cacerts
Q=209; G=3986; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
SA=${SA:-rnd_alt_fake_rep2}; SB=${SB:-hardcorp74}; N=${N:-15}
SITES=${SITES:-"discord.com rutracker.org www.facebook.com x.com www.youtube.com youtubei.googleapis.com i.ytimg.com"}
CB="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"
MK="-o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000"
NFQ="-o $W -m connmark --mark 0x08000000/0x08000000 -p tcp --dport 443 $CB -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
IN="-i $W -m connmark --mark 0x08000000/0x08000000 -p tcp --sport 443 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -j NFQUEUE --queue-num $Q --queue-bypass"
NP=""
clean() {
    [ -n "$NP" ] && kill $NP 2>/dev/null
    iptables -w 2 -t mangle -D POSTROUTING $NFQ 2>/dev/null; iptables -w 2 -t mangle -D PREROUTING $IN 2>/dev/null
    iptables -w 2 -t mangle -D VPN_ZAPRET -m connmark --mark 0x08000000/0x08000000 -j RETURN 2>/dev/null
    iptables -w 2 -t mangle -D OUTPUT $MK 2>/dev/null
    iptables -w 2 -t nat -D OUTPUT -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN 2>/dev/null
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O
iptables -w 2 -t nat -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN
iptables -w 2 -t mangle -I OUTPUT 1 $MK
iptables -w 2 -t mangle -I VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN
iptables -w 2 -t mangle -I POSTROUTING 1 $NFQ
iptables -w 2 -t mangle -I PREROUTING 1 $IN
ipof() {
    case "$1" in *facebook.com) u="https://8.8.8.8/resolve?name=$1&type=A&edns_client_subnet=185.15.56.0/24" ;; *) u="https://1.1.1.1/dns-query?name=$1&type=A" ;; esac
    $VG $G -c "curl -s -m 6 --capath $CA -H accept:application/dns-json '$u'" | grep -oE '"data":"[0-9.]+"' | head -1 | grep -oE '[0-9.]+'
}
{ for h in $SITES; do echo "$h $(ipof $h)"; done; echo "www.facebook.com 157.240.205.35"; } | grep -v " $" > $D/abrep2.ips
cat $D/abrep2.ips >> $O
BIG=""; for g in X25519Kyber768Draft00:X25519 X25519MLKEM768:X25519; do $VG $G -c "curl -s -o /dev/null -m 6 --curves $g --interface $W --capath $CA https://ya.ru/" 2>/dev/null && { BIG="$g"; break; }; done
echo "BIG=$BIG A=$SA B=$SB" >> $O
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
args() { ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args "$1" "$Q" ); }
AA=$(args $SA); AB=$(args $SB)
[ -n "$AA" ] && [ -n "$AB" ] || { echo "нет аргументов" >> $O; exit 1; }
up() {   # аргументы
    set -f; $NQ $1 > $D/abrep2-nq.log 2>&1 & NP=$!; set +f
    i=0; while [ $i -lt 30 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/abrep2-nq.log; do sleep 0.1; i=$((i + 1)); done
    kill -0 $NP 2>/dev/null
}
down() { kill $NP 2>/dev/null; wait $NP 2>/dev/null; NP=""; }
one() {   # имя адрес [кривые]
    $VG $G -c "curl -s -o /dev/null -m 6 --interface $W --capath $CA ${3:+--curves $3} --resolve $1:443:$2 -w '%{http_code} %{time_appconnect}' https://$1/; echo \" \$?\"" 2>/dev/null | tr -d '\n'
}
pass() {   # имя-стратегии аргументы круг
    up "$2" || { echo "$(date +%T) $3 $1 nfqws2 не встал" >> $O; down; return; }
    q0=$(awk '$1 == 209 { print $8 }' /proc/net/netfilter/nfnetlink_queue)
    n=0; pids=""
    while read -r h ip; do
        n=$((n + 1))
        one $h $ip > $D/ab.n.$n & pids="$pids $!"
        [ -n "$BIG" ] && { one $h $ip $BIG > $D/ab.b.$n & pids="$pids $!"; }
    done < $D/abrep2.ips
    wait $pids
    q1=$(awk '$1 == 209 { print $8 " " $6 " " $7 }' /proc/net/netfilter/nfnetlink_queue)
    echo "$(date +%T) $3 $1 очередь: пакетов $(( ${q1%% *} - q0 )), сброшено ядром/программой ${q1#* }" >> $O
    n=0
    while read -r h ip; do
        n=$((n + 1))
        echo "$(date +%T) $3 $1 $h $ip обычный: $(cat $D/ab.n.$n) | большой: $(cat $D/ab.b.$n 2>/dev/null)" >> $O
    done < $D/abrep2.ips
    grep -q '^ *209 ' /proc/net/netfilter/nfnetlink_queue || echo "$(date +%T) $3 $1 ОЧЕРЕДЬ ПРОПАЛА" >> $O
    down
    sleep 2
}
k=1
while [ $k -le $N ]; do
    if [ $((k % 2)) -eq 1 ]; then pass A "$AA" $k; pass B "$AB" $k; else pass B "$AB" $k; pass A "$AA" $k; fi
    k=$((k + 1))
done
echo "готово $(date +%T)" >> $O
