#!/system/bin/sh
# Стенд 16.12: Мета молчит по имени даже на голом HTTP :80 — собирает ли ТСПУ имя обратно. Сырые запросы (rq.sh):
# вид заголовка Host и разрез на куски по порядку отдельными сегментами; плюс свой nfqws2 на :80 (беспорядок, подделки).
# Группа 3984 мимо обхода модуля, AdGuard и DNS телефона; цели — facebook на двух адресах и instagram.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb
D=/data/local/tmp/dq1; O=${O:-$D/hs.txt}
W=$(grep '^wan=' $M/status | cut -d= -f2)
Q=209; G=3984; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
N=${N:-3}
TG=${TG:-"www.facebook.com@157.240.205.35 www.facebook.com@31.13.72.36 www.instagram.com@157.240.205.174"}
MK="-o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x02000000/0x02000000"
NFQ="-o $W -m connmark --mark 0x02000000/0x02000000 -p tcp --dport 80 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
IN="-i $W -m connmark --mark 0x02000000/0x02000000 -p tcp --sport 80 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -j NFQUEUE --queue-num $Q --queue-bypass"
NP=""
clean() {
    [ -n "$NP" ] && kill $NP 2>/dev/null
    iptables -w 2 -t mangle -D POSTROUTING $NFQ 2>/dev/null; iptables -w 2 -t mangle -D PREROUTING $IN 2>/dev/null
    iptables -w 2 -t mangle -D VPN_ZAPRET -m connmark --mark 0x02000000/0x02000000 -j RETURN 2>/dev/null
    iptables -w 2 -t mangle -D OUTPUT $MK 2>/dev/null
    iptables -w 2 -t nat -D OUTPUT -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN 2>/dev/null
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O
grep -q '^ *209 ' /proc/net/netfilter/nfnetlink_queue && { echo "очередь 209 занята" >> $O; exit 1; }
iptables -w 2 -t nat -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN
iptables -w 2 -t mangle -I OUTPUT 1 $MK
iptables -w 2 -t mangle -I VPN_ZAPRET 1 -m connmark --mark 0x02000000/0x02000000 -j RETURN
iptables -w 2 -t mangle -I POSTROUTING 1 $NFQ
iptables -w 2 -t mangle -I PREROUTING 1 $IN
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
FULL=$( ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 "$Q" ) )
HEAD=${FULL%%--filter-tcp*}
T="--filter-tcp=80 --filter-l7=http --payload=http_req"
F="--lua-desync=fake:blob=fake_default_http:repeats=2:tcp_ts=-10000:fool=fool_nots"
VARS=${VARS:-"ex fb lc mc ns tab dot nowww abs eol s2h s2 s6 s2l n_d2 n_fd2 n_fds n_hfs n_fd20"}
U='User-Agent: curl/8.5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n'
pieces() {   # вариант имя -> пауза и куски для rq.sh
    h=$2; a=${h%%.*}; b=${h#*.}; b1=${b%%.*}; b2=${b#*.}
    case "$1" in
        ex) echo "0 'GET / HTTP/1.1\r\nHost: example.com\r\n$U'" ;;
        fb|n_*) echo "0 'GET / HTTP/1.1\r\nHost: $h\r\n$U'" ;;
        lc) echo "0 'GET / HTTP/1.1\r\nhost: $h\r\n$U'" ;;
        mc) echo "0 'GET / HTTP/1.1\r\nHost: $(echo $h | awk '{for (i = 1; i <= length($0); i++) {c = substr($0, i, 1); printf "%s", (i % 2 ? toupper(c) : c)}}')\r\n$U'" ;;
        ns) echo "0 'GET / HTTP/1.1\r\nHost:$h\r\n$U'" ;;
        tab) echo "0 'GET / HTTP/1.1\r\nHost:\t$h\r\n$U'" ;;
        dot) echo "0 'GET / HTTP/1.1\r\nHost: $h.\r\n$U'" ;;
        nowww) echo "0 'GET / HTTP/1.1\r\nHost: $b\r\n$U'" ;;
        abs) echo "0 'GET http://$h/ HTTP/1.1\r\nHost: example.com\r\n$U'" ;;
        eol) echo "0 'GET / HTTP/1.1\nHost: $h\n$(echo "$U" | sed 's/\\r//g')'" ;;
        s2h) echo "0.3 'GET / HTTP/1.1\r\n' 'Host: $h\r\n$U'" ;;
        s2) echo "0.3 'GET / HTTP/1.1\r\nHost: $a.$(echo $b1 | cut -c1-4)' '$(echo $b1 | cut -c5-).$b2\r\n$U'" ;;
        s6) echo "0.3 'GET / HTTP/1.1\r\nHo' 'st: $a' '.$(echo $b1 | cut -c1-3)' '$(echo $b1 | cut -c4-)' '.$b2' '\r\n$U'" ;;
        s2l) echo "2 'GET / HTTP/1.1\r\nHost: $a.$(echo $b1 | cut -c1-4)' '$(echo $b1 | cut -c5-).$b2\r\n$U'" ;;
    esac
}
vargs() {
    case "$1" in
        n_d2) echo "$HEAD $T --lua-desync=multidisorder:pos=method+2,midsld" ;;
        n_fd2) echo "$HEAD $T $F --lua-desync=multidisorder:pos=method+2,midsld" ;;
        n_fds) echo "$HEAD $T --lua-desync=fakedsplit:pos=midsld:tcp_ts=-10000:fool=fool_nots" ;;
        n_hfs) echo "$HEAD $T --lua-desync=hostfakesplit:host=example.com:tcp_ts=-10000:fool=fool_nots" ;;
        n_fd20) echo "$HEAD $T $F --lua-desync=multidisorder:pos=$(seq -s, 1 19)" ;;
    esac
}
echo "wan=$W vars=$VARS" >> $O
for v in $VARS; do case $v in n_*) echo "$v: $(vargs $v | sed 's/.*vpn-tether.lua //')" >> $O ;; esac; done
up() {
    set -f; $NQ $1 > $D/hs-nq.log 2>&1 & NP=$!; set +f
    w=0; while [ $w -lt 30 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/hs-nq.log; do sleep 0.1; w=$((w + 1)); done
    kill -0 $NP 2>/dev/null
}
down() { [ -n "$NP" ] && { kill $NP 2>/dev/null; wait $NP 2>/dev/null; }; NP=""; }
pass() {
    v=$1; r=$2
    case $v in n_*) up "$(vargs $v)" || { echo "$(date +%T) $r $v nfqws2 не встал: $(head -c 300 $D/hs-nq.log)" >> $O; down; return; } ;; esac
    q0=$(awk '$1 == 209 { print $8 }' /proc/net/netfilter/nfnetlink_queue)
    n=0; pids=""
    for t in $TG; do
        n=$((n + 1)); h=${t%@*}; ip=${t#*@}
        eval "set -- $(pieces $v $h)"
        $VG $G -c "$(printf 'sh %s/rq.sh %s %s' $D $ip "$1"; shift; for p in "$@"; do printf " '%s'" "$p"; done)" > $D/hs.r.$n 2>&1 & pids="$pids $!"
    done
    wait $pids
    q1=$(awk '$1 == 209 { print $8 }' /proc/net/netfilter/nfnetlink_queue)
    n=0
    for t in $TG; do n=$((n + 1)); echo "$(date +%T) $r $v $t: $(cat $D/hs.r.$n)$([ -n "$q0" ] && echo " (оч $((q1 - q0)))")" >> $O; done
    down
    sleep 1
}
RV=""; for v in $VARS; do RV="$v $RV"; done
k=1
while [ $k -le $N ]; do
    if [ $((k % 2)) -eq 1 ]; then L=$VARS; else L=$RV; fi
    for v in $L; do pass $v $k; done
    k=$((k + 1))
done
echo "готово $(date +%T)" >> $O
