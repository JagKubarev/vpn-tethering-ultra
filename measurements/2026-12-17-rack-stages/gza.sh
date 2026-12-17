#!/system/bin/sh
# Стенд 17.12 вечер (копия gzj.sh): anti_throttle на кэше YOTA — число подделок или TTL. atN — подделки tls_google с autottl (-1, 3–20), N повторов, + разрез как в стратегии; ttN — то же с TTL 5. Стратегия — STRAT (по умолчанию v6). zzN — нулевая подделка 0x00000000 с autottl; gfN — tls_google без TTL (до сервера), плохой ack. v6c — v6 без synack при любой STRAT (контроль в том же прогоне). nsN — tls_google без расширения SNI (blob $D/tls_google_nosni.bin), autottl; rsN — tls_google с tls_mod=rndsni, autottl. yN — как jN, но подделки с autottl и плохим ack вместо плохой суммы. qN — без разреза, только N нулевых подделок с плохой суммой (для имён без фильтра). s0 — только разрез midsld; qsN — N нулевых с плохой суммой + разрез midsld; akN — N нулевых с плохим ack (как у v6), без разреза (anN был ошибкой: ловился шаблоном a*); qcN — плохая сумма, байты как у начала ClientHello; qoN — плохая сумма, seq −10000. S_<имя> — стратегия модуля целиком (zapret2_scan_args, без потолка TTL). fn_<имя> — fake_default_tls с этим именем ×2 + midsld (как v6); tg2m — tls_google ×2 + midsld; tg2a — tls_google ×2 + разрез anti_throttle. aksN — ak + разрез midsld (= ядро v6 с N подделками). hx<hex>_<N> — N подделок с плохой суммой и содержимым hex, без разреза; sp<pos> — только разрез ClientHello. hfs — hostfakesplit google.com (v6_hfs 12.12); rw_<вариант> — он же с малым окном; URL=путь — скорость вместо /generate_204; hk<hex> — 5 подделок с плохим ack; ho<hex> — 5 с плохой суммой и seq −10000.
# (дальше — шапка gz.sh)
# если ClientHello порезан на 30 кусков вне очереди (без подделок). Свой nfqws2 на очереди 211, gid 3980, бит 0x08000000
# (его демон не считает ни мёртвым фронтом, ни стойкой). Варианты: z — без обхода, v6 — как модуль без окна, d30 — 30 кусков
# вне очереди, fd30 — подделка впереди + 30 кусков. Запрос — /generate_204 с именем googlevideo.com на адрес стойки.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb
D=${D:-/data/local/tmp/gz1}; O=$D/gz.txt; mkdir -p $D
W=$(grep '^wan=' $M/status | cut -d= -f2)
CA=/apex/com.android.conscrypt/cacerts
Q=${Q:-211}; G=${G:-3980}; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
N=${N:-4}; H=${H:-rr1---sn-5go7yner.googlevideo.com}
RACKS=${RACKS:-"173.194.151.69 173.194.160.163 173.194.160.161 173.194.164.210 173.194.164.245 173.194.6.133 74.125.104.199 74.125.104.232 74.125.108.101 74.125.110.138 74.125.110.166 74.125.111.117 74.125.111.131 74.125.154.197 74.125.99.101"}
CB="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"
MK="-o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000"
NFQ="-o $W -m connmark --mark 0x08000000/0x08000000 -m owner --gid-owner $G -p tcp --dport 443 $CB -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
IN="-i $W -m connmark --mark 0x08000000/0x08000000 -p tcp --sport 443 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -j NFQUEUE --queue-num $Q --queue-bypass"
RT="-m owner --gid-owner $G -j RETURN"
NP=""
clean() {
    [ -n "$NP" ] && kill $NP 2>/dev/null
    iptables -w 2 -t mangle -D POSTROUTING $NFQ 2>/dev/null; iptables -w 2 -t mangle -D PREROUTING $IN 2>/dev/null
    iptables -w 2 -t mangle -D VPN_ZAPRET $RT 2>/dev/null
    iptables -w 2 -t mangle -D OUTPUT $MK 2>/dev/null
    iptables -w 2 -t nat -D OUTPUT -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN 2>/dev/null
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O
grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && { echo "очередь $Q занята" >> $O; exit 1; }
iptables -w 2 -t nat -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN
iptables -w 2 -t mangle -I OUTPUT 1 $MK
iptables -w 2 -t mangle -I VPN_ZAPRET 1 $RT
iptables -w 2 -t mangle -I POSTROUTING 1 $NFQ
iptables -w 2 -t mangle -I PREROUTING 1 $IN
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
FULL=$( ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args ${STRAT:-vt_soft_crck_v6} "$Q" ) )
[ -n "$FULL" ] || { echo "нет аргументов" >> $O; exit 1; }
HEAD=${FULL%%--filter-tcp*}
T="--filter-tcp=443 --filter-l7=tls --payload=tls_client_hello"
P30=$(seq -s, 1 29)
VARS=${VARS:-"z v6 d30 fd30"}
vargs() {
    case "$1" in
        hfs) echo "$HEAD $T --lua-desync=hostfakesplit:host=google.com:tcp_ts=-1000:tcp_md5:repeats=2" ;;
        rw_*) x=$(vargs ${1#rw_}); echo "$HEAD --filter-tcp=443 --out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1 ${x#*--payload=tls_client_hello }" | sed "s|vt_wssize_ramp:wsize=1:scale=1 |&--payload=tls_client_hello |" ;;
        hk*) echo "$HEAD $T --lua-desync=fake:blob=0x${1#hk}:tcp_ack=-66000:tcp_ts_up:repeats=5:fool=fool_nots" ;;
        ho*) echo "$HEAD $T --lua-desync=fake:blob=0x${1#ho}:badsum:tcp_seq=-10000:repeats=5" ;;
        hx*) x=${1#hx}; echo "$HEAD $T --lua-desync=fake:blob=0x${x%_*}:badsum:repeats=${x#*_}" ;;
        sp*) echo "$HEAD $T --lua-desync=multisplit:pos=${1#sp}" ;;
        aks*) echo "$HEAD $T --lua-desync=fake:blob=0x00000000:tcp_ack=-66000:tcp_ts_up:repeats=${1#aks}:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
        ak*) echo "$HEAD $T --lua-desync=fake:blob=0x00000000:tcp_ack=-66000:tcp_ts_up:repeats=${1#ak}:fool=fool_nots" ;;
        qc*) echo "$HEAD $T --lua-desync=fake:blob=0x16030102:badsum:repeats=${1#qc}" ;;
        qo*) echo "$HEAD $T --lua-desync=fake:blob=0x00000000:badsum:tcp_seq=-10000:repeats=${1#qo}" ;;
        z) echo "$HEAD $T --lua-desync=pass" ;;
        v6) echo "$FULL" ;;
        d30) echo "$HEAD $T --lua-desync=multidisorder:pos=$P30" ;;
        s1) echo "$HEAD $T --lua-desync=multisplit:pos=1" ;;
        s2) echo "$HEAD $T --lua-desync=multisplit:pos=2" ;;
        f0s1) echo "$HEAD $T --lua-desync=fake:blob=0x00000000:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=1" ;;
        gv) echo "$HEAD $T --lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=rr1---sn-5go7yner.gvt1.com:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
        gg) echo "$HEAD $T --lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
        gs) echo "$HEAD $T --lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.gstatic.com:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
        g5) echo "$HEAD $T --lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=5ka.ru:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
        nof) echo "$HEAD $T --lua-desync=multisplit:pos=midsld" ;;
        http) echo "$HEAD $T --lua-desync=fake:blob=fake_default_http:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
        quic) echo "$HEAD $T --lua-desync=fake:blob=quic_google:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
        stun) echo "$HEAD $T --lua-desync=fake:blob=stun_fake:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
        rnd) echo "$HEAD $T --lua-desync=fake:blob=0x5f635932f4d5b8fec47a3716dc92d2c47dd50bd8efa5eee1d146fedc997c5a4d6c0c55b19a3d476e1304b7f63a69d89e4b70ab3ad7d25b8ebdf29418fcbce3ae:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
        fn_*) echo "$HEAD $T --lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=${1#fn_}:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
        tg2m) echo "$HEAD $T --lua-desync=fake:blob=tls_google:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
        tg2a) echo "$HEAD $T --lua-desync=fake:blob=tls_google:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=1,midsld:seqovl=1:seqovl_pattern=tls_google:tcp_ts_up" ;;
        S_*) ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args "${1#S_}" "$Q" ) ;;
        v6c) ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 "$Q" ) | sed "s/ --new --filter-tcp=443 --payload=empty --lua-desync=synack:repeats=2//" ;;
        zz*) echo "$HEAD $T --lua-desync=fake:blob=0x00000000:ip_autottl=-1,3-20:repeats=${1#zz}:tcp_ack=-66000 --lua-desync=multisplit:pos=1,midsld:seqovl=1:seqovl_pattern=tls_google:tcp_ts_up" ;;
        gf*) echo "$HEAD $T --lua-desync=fake:blob=tls_google:repeats=${1#gf}:tcp_ack=-66000 --lua-desync=multisplit:pos=1,midsld:seqovl=1:seqovl_pattern=tls_google:tcp_ts_up" ;;
        ns*) echo "$HEAD --blob=tls_nosni:@$D/tls_google_nosni.bin $T --lua-desync=fake:blob=tls_nosni:ip_autottl=-1,3-20:repeats=${1#ns}:tcp_ack=-66000 --lua-desync=multisplit:pos=1,midsld:seqovl=1:seqovl_pattern=tls_google:tcp_ts_up" ;;
        rs*) echo "$HEAD $T --lua-desync=fake:blob=tls_google:tls_mod=rndsni:ip_autottl=-1,3-20:repeats=${1#rs}:tcp_ack=-66000 --lua-desync=multisplit:pos=1,midsld:seqovl=1:seqovl_pattern=tls_google:tcp_ts_up" ;;
        at*) echo "$HEAD $T --lua-desync=fake:blob=tls_google:ip_autottl=-1,3-20:repeats=${1#at}:tcp_ack=-66000 --lua-desync=multisplit:pos=1,midsld:seqovl=1:seqovl_pattern=tls_google:tcp_ts_up" ;;
        tt*) echo "$HEAD $T --lua-desync=fake:blob=tls_google:ip_ttl=5:repeats=${1#tt}:tcp_ack=-66000 --lua-desync=multisplit:pos=1,midsld:seqovl=1:seqovl_pattern=tls_google:tcp_ts_up" ;;
        a*) echo "$FULL" | sed "s/ --new --filter-tcp=443 --payload=empty --lua-desync=synack:repeats=2//; s/--payload=tls_client_hello --lua-desync=/--payload=tls_client_hello --lua-desync=fake:blob=0x00000000:tcp_ack=-66000:tcp_ts_up:repeats=${1#a}:fool=fool_nots --lua-desync=/" ;;
        s0) echo "$HEAD $T --lua-desync=multisplit:pos=midsld" ;;
        qs*) echo "$HEAD $T --lua-desync=fake:blob=0x00000000:badsum:repeats=${1#qs} --lua-desync=multisplit:pos=midsld" ;;
        q*) echo "$HEAD $T --lua-desync=fake:blob=0x00000000:badsum:repeats=${1#q}" ;;
        y*) echo "$FULL" | sed "s/ --new --filter-tcp=443 --payload=empty --lua-desync=synack:repeats=2//; s/--payload=tls_client_hello --lua-desync=/--payload=tls_client_hello --lua-desync=fake:blob=0x00000000:ip_autottl=-1,3-20:tcp_ack=-66000:repeats=${1#y} --lua-desync=/" ;;
        j*) echo "$FULL" | sed "s/ --new --filter-tcp=443 --payload=empty --lua-desync=synack:repeats=2//; s/--payload=tls_client_hello --lua-desync=/--payload=tls_client_hello --lua-desync=fake:blob=0x00000000:badsum:repeats=${1#j} --lua-desync=/" ;;
        v6n) echo "$FULL" | sed "s/ --new --filter-tcp=443 --payload=empty --lua-desync=synack:repeats=2//" ;;
        v6b) echo "$FULL" | sed "s/synack:repeats=2/synack:badsum:repeats=2/" ;;
        v6t) echo "$FULL" | sed "s/synack:repeats=2/synack:ip_ttl=7:repeats=2/" ;;
        fd30) echo "$HEAD $T --lua-desync=fake:blob=tls_max:repeats=1:tcp_ts=-10000:fool=fool_nots --lua-desync=multidisorder:pos=$P30" ;;
    esac
}
echo "wan=$W vars=$VARS host=$H" >> $O
for v in $VARS; do echo "$v: $(vargs $v | sed 's/.*vpn-tether.lua //' | cut -c1-400)" >> $O; done
up() {
    set -f; $NQ $1 > $D/nq.log 2>&1 & NP=$!; set +f
    w=0; while [ $w -lt 30 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/nq.log; do sleep 0.1; w=$((w + 1)); done
    kill -0 $NP 2>/dev/null
}
down() { kill $NP 2>/dev/null; wait $NP 2>/dev/null; NP=""; }
one() {   # адрес
    # URL — скорость: до 16 МБ за 10 с с этого адреса (Host dl.google.com, имя в TLS — $H)
    [ -n "$URL" ] && { $VG $G -c "curl -s -k -o /dev/null -m 10 -r 0-16777215 --interface $W --resolve $H:443:$1 -H 'Host: dl.google.com' -w '%{http_code} %{speed_download}' https://$H$URL; echo \" \$?\"" 2>/dev/null; return; }
    $VG $G -c "curl -s -o /dev/null -m 6 --interface $W --capath $CA --resolve $H:443:$1 -w '%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} %{local_port}' https://$H/generate_204; echo \" \$?\"" 2>/dev/null | tr -d '\n'
}
pass() {   # вариант круг
    up "$(vargs $1)" || { echo "$(date +%T) $2 $1 nfqws2 не встал: $(head -c 300 $D/nq.log)" >> $O; down; return; }
    q0=$(awk -v q=$Q '$1 == q { print $8 }' /proc/net/netfilter/nfnetlink_queue)
    n=0; pids=""
    for ip in $RACKS; do n=$((n + 1)); one $ip > $D/r.$n & pids="$pids $!"; done
    wait $pids
    q1=$(awk -v q=$Q '$1 == q { print $8 }' /proc/net/netfilter/nfnetlink_queue)
    echo "$(date +%T) $2 $1 очередь: пакетов $((q1 - q0))" >> $O
    n=0
    for ip in $RACKS; do n=$((n + 1)); echo "R $2 $1 $ip $(cat $D/r.$n)" >> $O; done
    down
    sleep 3
}
tcpdump -i $W -n -s 96 -U -w $D/gz.pcap "tcp port 443 and ($(echo $RACKS | sed 's/ / or host /g; s/^/host /'))" 2>/dev/null & TPD=$!
RV=""; for v in $VARS; do RV="$v $RV"; done
k=1
while [ $k -le $N ]; do
    if [ $((k % 2)) -eq 1 ]; then L=$VARS; else L=$RV; fi
    for v in $L; do pass $v $k; done
    k=$((k + 1))
done
kill $TPD 2>/dev/null
echo "готово $(date +%T)" >> $O
