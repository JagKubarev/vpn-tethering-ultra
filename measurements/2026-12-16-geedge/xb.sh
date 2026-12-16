#!/system/bin/sh
# Стенд 16.12 днём: почему автопроверка пишет xb28 (большой ClientHello) у facebook и rutracker — та же v6, сайты проверки, кривые как у стендов (full) и как у scan.sh с 13.12 (fullp, + P-256:P-384)
# Основа — abpad.sh (13.12): свой nfqws2 на очереди 209, gid 3986, curl мимо AdGuard и мимо очереди демона.
# Варианты по кругу, порядок в чётных кругах обратный. Пишем код, время и rc каждого curl, пакеты очереди.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb
D=/data/local/tmp/dq1; O=${O:-$D/xb.txt}
W=${W:-$(grep '^wan=' $M/status | cut -d= -f2)}
CA=/apex/com.android.conscrypt/cacerts
Q=209; G=3984; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
N=${N:-6}
SITES=${SITES:-"discord.com rutracker.org www.facebook.com x.com www.linkedin.com medium.com www.patreon.com meduza.io"}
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
grep -q '^ *209 ' /proc/net/netfilter/nfnetlink_queue && { echo "очередь 209 занята" >> $O; exit 1; }
iptables -w 2 -t nat -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN
iptables -w 2 -t mangle -I OUTPUT 1 $MK
iptables -w 2 -t mangle -I VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN
iptables -w 2 -t mangle -I POSTROUTING 1 $NFQ
iptables -w 2 -t mangle -I PREROUTING 1 $IN
ipof() {
    case "$1" in *facebook.com) u="https://8.8.8.8/resolve?name=$1&type=A&edns_client_subnet=185.15.56.0/24" ;; *) u="https://1.1.1.1/dns-query?name=$1&type=A" ;; esac
    $VG $G -c "curl -s -m 6 --capath $CA -H accept:application/dns-json '$u'" | grep -oE '"data":"[0-9.]+"' | head -1 | grep -oE '[0-9.]+'
}
{ for h in $SITES; do echo "$h $(ipof $h)"; done; echo "www.facebook.com 157.240.205.35"; } | grep -v " $" > $D/xb.ips
cat $D/xb.ips >> $O
BIG="X25519Kyber768Draft00:X25519"; BIGP="X25519Kyber768Draft00:X25519:P-256:P-384"
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
FULL=$( ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 "$Q" ) )
[ -n "$FULL" ] || { echo "нет аргументов" >> $O; exit 1; }
HEAD=${FULL%%--filter-tcp*}
T="--filter-tcp=443 --filter-l7=tls --payload=tls_client_hello"
P8="1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"
P12="1,2,3,sniext+1,host+1,host+2,midsld-2,midsld,midsld+2,endhost-2,endhost-1"
P20="1,2,3,4,5,6,sniext+1,sniext+2,host+1,host+2,host+3,midsld-2,midsld-1,midsld,midsld+1,midsld+2,endhost-2,endhost-1,endhost"
VARS=${VARS:-"z d20 d20n d30n s20"}
vargs() {
    case "$1" in
        d2) echo "$HEAD $T --lua-desync=multidisorder:pos=midsld" ;;
        fd2) echo "$HEAD $T --lua-desync=fake:blob=tls_max:repeats=1:tcp_ts=-10000:fool=fool_nots --lua-desync=multidisorder:pos=midsld" ;;
        af2) echo "$HEAD $T --lua-desync=multidisorder:pos=midsld --lua-desync=fake:blob=tls_max:repeats=1:tcp_ts=-10000:fool=fool_nots" ;;
        fdd) echo "$HEAD $T --lua-desync=fakeddisorder:pos=midsld:tcp_ts=-10000:fool=fool_nots" ;;
        ffdd) echo "$HEAD $T --lua-desync=fake:blob=tls_max:repeats=1:tcp_ts=-10000:fool=fool_nots --lua-desync=fakeddisorder:pos=midsld:tcp_ts=-10000:fool=fool_nots" ;;
        fn10) echo "$HEAD $T --lua-desync=fake:blob=tls_max:repeats=1:tcp_ts=-10000:fool=fool_nots --lua-desync=multidisorder:pos=$(seq -s, 1 9)" ;;
        fz10) echo "$HEAD $T --lua-desync=fake:blob=0x00000000:repeats=1:tcp_ts=-10000:fool=fool_nots --lua-desync=multidisorder:pos=$(seq -s, 1 9)" ;;
        n[0-9]*) echo "$HEAD $T --lua-desync=multidisorder:pos=$(seq -s, 1 $((${1#n} - 1)))" ;;
        s[0-9]*) echo "$HEAD $T --lua-desync=multisplit:pos=$(seq -s, 1 $((${1#s} - 1)))" ;;
        z) echo "$HEAD $T --lua-desync=pass" ;;
        full|fullp) echo "$FULL" ;;
        fn20) echo "$HEAD $T --lua-desync=fake:blob=tls_max:repeats=2:tcp_ts=-10000:fool=fool_nots --lua-desync=multidisorder:pos=$(seq -s, 1 19)" ;;
        fmd5) echo "$FULL" | sed 's/:tcp_ts=-10000:fool=fool_nots/:tcp_md5/g' ;;
        fseq) echo "$FULL" | sed 's/:tcp_ts=-10000:fool=fool_nots/:tcp_seq=-10000:tcp_ack=-66000/g' ;;
        s8) echo "$HEAD $T --lua-desync=multisplit:pos=$P8" ;;
        d2) echo "$HEAD $T --lua-desync=multidisorder:pos=midsld" ;;
        d3) echo "$HEAD $T --lua-desync=multidisorder:pos=host+1,midsld" ;;
        d5) echo "$HEAD $T --lua-desync=multidisorder:pos=1,host+1,midsld,endhost-1" ;;
        d8) echo "$HEAD $T --lua-desync=multidisorder:pos=$P8" ;;
        d12) echo "$HEAD $T --lua-desync=multidisorder:pos=$P12" ;;
        d20n) echo "$HEAD $T --lua-desync=multidisorder:pos=1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19" ;;
        d30n) echo "$HEAD $T --lua-desync=multidisorder:pos=1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29" ;;
        s20) echo "$HEAD $T --lua-desync=multisplit:pos=$P20" ;;
        d20) echo "$HEAD $T --lua-desync=multidisorder:pos=$P20" ;;
    esac
}
echo "BIG=$BIG wan=$W vars=$VARS" >> $O
for v in $VARS; do echo "$v: $(vargs $v | sed 's/.*vpn-tether.lua //')" >> $O; done
up() {
    set -f; $NQ $1 > $D/xb-nq.log 2>&1 & NP=$!; set +f
    w=0; while [ $w -lt 30 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/xb-nq.log; do sleep 0.1; w=$((w + 1)); done
    kill -0 $NP 2>/dev/null
}
down() { kill $NP 2>/dev/null; wait $NP 2>/dev/null; NP=""; }
one() {   # имя адрес [кривые]
    $VG $G -c "curl -s -o /dev/null -m 6 --interface $W --capath $CA ${3:+--curves $3} --resolve $1:443:$2 -w '%{http_code} %{time_appconnect}' https://$1/; echo \" \$?\"" 2>/dev/null | tr -d '\n'
}
pass() {   # вариант круг
    up "$(vargs $1)" || { echo "$(date +%T) $2 $1 nfqws2 не встал: $(head -c 300 $D/xb-nq.log)" >> $O; down; return; }
    q0=$(awk '$1 == 209 { print $8 }' /proc/net/netfilter/nfnetlink_queue)
    n=0; pids=""
    while read -r h ip; do
        n=$((n + 1))
        one $h $ip > $D/xb.n.$n & pids="$pids $!"
        [ -n "$BIG" ] && { one $h $ip $([ $1 = fullp ] && echo $BIGP || echo $BIG) > $D/xb.b.$n & pids="$pids $!"; }
    done < $D/xb.ips
    wait $pids
    q1=$(awk '$1 == 209 { print $8 " " $6 " " $7 }' /proc/net/netfilter/nfnetlink_queue)
    echo "$(date +%T) $2 $1 очередь: пакетов $(( ${q1%% *} - q0 )), сброшено ядром/программой ${q1#* }" >> $O
    n=0
    while read -r h ip; do
        n=$((n + 1))
        echo "$(date +%T) $2 $1 $h $ip обычный: $(cat $D/xb.n.$n) | большой: $(cat $D/xb.b.$n 2>/dev/null)" >> $O
    done < $D/xb.ips
    down
    sleep 2
}
RV=""; for v in $VARS; do RV="$v $RV"; done
k=1
while [ $k -le $N ]; do
    if [ $((k % 2)) -eq 1 ]; then L=$VARS; else L=$RV; fi
    for v in $L; do pass $v $k; done
    k=$((k + 1))
done
echo "готово $(date +%T)" >> $O
