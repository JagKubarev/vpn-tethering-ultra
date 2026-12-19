#!/system/bin/sh
# Стенд 19.12: молчащие по TLS/TCP адреса Google — приёмы, что прячут TLS в начале потока. Свой nfqws2 на очереди $Q, gid $G,
# бит 0x08000000 (демон не считает такие соединения своими: ни отказа фронту, ни подсчёта). Один профиль: всё TLS 443.
# Варианты: pass; ovl0 — разрез pos=1,midsld с 64 нулями перед первым куском (seqovl, сервер их отбросит как старые);
# ovlh — то же, но вместо нулей «GET / HTTP/1.1…» (HTTP на этих адресах проходит); ovlhf — ovlh + подделки v6 впереди;
# ext — tls_ext_split с seqovl HTTP; oob — байт срочных данных перед ClientHello. Цели — IPS, имя www.google.com.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
Q=${Q:-213}; G=${G:-3982}; N=${N:-3}; D=/data/local/tmp/gzs; O=$D/gzs.txt; mkdir -p $D
W=$(grep '^wan=' $M/status | cut -d= -f2); CA=/apex/com.android.conscrypt/cacerts
IPS=${IPS:-"142.251.155.119 172.217.114.4 172.217.116.4 142.251.155.4"}; H=${H:-www.google.com}
HTTP=0x474554202f20485454502f312e310d0a486f73743a207777772e676f6f676c652e636f6d0d0a0d0a
I="iptables -w 2 -t mangle"
MK="-o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000"
NFQ="-o $W -m connmark --mark 0x08000000/0x08000000 -m owner --gid-owner $G -p tcp --dport 443 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
RT="-m owner --gid-owner $G -j RETURN"
NP=""
clean() { [ -n "$NP" ] && kill $NP 2>/dev/null; $I -D POSTROUTING $NFQ 2>/dev/null; $I -D VPN_ZAPRET $RT 2>/dev/null; $I -D OUTPUT $MK 2>/dev/null; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O
grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && { echo "очередь $Q занята" >> $O; exit 1; }
$I -I OUTPUT 1 $MK; $I -I VPN_ZAPRET 1 $RT; $I -I POSTROUTING 1 $NFQ
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
FULL=$( ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 "$Q" ) )
HEAD=${FULL%%--filter-tcp*}
T="--filter-tcp=443 --filter-l7=tls --payload=tls_client_hello"
FK="--lua-desync=fake:blob=0x00000000:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots"
vargs() {
    case "$1" in
        pass) echo "$HEAD $T --lua-desync=pass" ;;
        v6) echo "$HEAD $T $FK --lua-desync=multisplit:pos=midsld" ;;
        ovl0) echo "$HEAD $T --lua-desync=multisplit:pos=1,midsld:seqovl=64" ;;
        ovlh) echo "$HEAD $T --lua-desync=multisplit:pos=1,midsld:seqovl=40:seqovl_pattern=$HTTP" ;;
        ovlhf) echo "$HEAD $T $FK --lua-desync=multisplit:pos=1,midsld:seqovl=40:seqovl_pattern=$HTTP" ;;
        ext) echo "$HEAD $T --lua-desync=tls_ext_split:seqovl=40:seqovl_pattern=$HTTP" ;;
        oob) echo "$HEAD $T --lua-desync=oob:byte=0" ;;
    esac
}
VARS=${VARS:-"pass v6 ovl0 ovlh ovlhf ext oob"}
echo "wan=$W vars=$VARS $(date +%T)" >> $O
up() { set -f; $NQ $1 > $D/nq.log 2>&1 & NP=$!; set +f
    w=0; while [ $w -lt 30 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/nq.log; do sleep 0.1; w=$((w + 1)); done; kill -0 $NP 2>/dev/null; }
down() { kill $NP 2>/dev/null; wait $NP 2>/dev/null; NP=""; }
k=1
while [ $k -le $N ]; do
    for v in $VARS; do
        up "$(vargs $v)" || { echo "$v: nfqws2 не встал $(head -c 200 $D/nq.log)" >> $O; down; continue; }
        n=0; pids=""
        for ip in $IPS; do n=$((n + 1)); $VG $G -c "$C -s -o /dev/null -m 8 --interface $W --capath $CA --resolve $H:443:$ip -w '%{http_code} %{time_appconnect}' https://$H/generate_204; echo \" \$?\"" > $D/r.$n 2>/dev/null & pids="$pids $!"; done
        wait $pids
        n=0; for ip in $IPS; do n=$((n + 1)); echo "R $k $v $ip $(cat $D/r.$n | tr -d '\n')" >> $O; done
        echo "$v: ошибок lua $(grep -ci 'error\|attempt' $D/nq.log)" >> $O
        down; sleep 1
    done
    k=$((k + 1))
done
echo "готово $(date +%T)" >> $O
