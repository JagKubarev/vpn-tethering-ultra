#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
# 22.12 (из wsf.sh 21.12): «разогрев» стойки — до TLS отдельное соединение HTTP :80 к тому же адресу. Варианты «имя:стратегия:режим»
# (0 — как есть, 1 — малое окно, 2 — разогрев :80 перед TLS), по кругу, порядок сдвигается каждый круг.
M=/data/adb/modules/vpn-to-hotspot-usb
D=/data/local/tmp/vtsim; O=$D/warm.txt
W=$(grep '^wan=' $M/status | cut -d= -f2)
CA=/apex/com.android.conscrypt/cacerts
Q=209; G=3985; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
N=${N:-8}
V=${V:-"v6:vt_soft_crck_v6:0 v6h:vt_soft_crck_v6:2 v6w:vt_soft_crck_v6:1"}
CL=${CL:-"5go7yner u14g55-jq ixh7rn76 4g5edndy"}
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
    $VG $G -c "curl -s -m 6 --capath $CA -H accept:application/dns-json 'https://1.1.1.1/dns-query?name=$1&type=A'" | grep -oE '"data":"[0-9.]+"' | head -1 | grep -oE '[0-9.]+'
}
: > $D/gvws.ips
for c in $CL; do for i in 1 2 3 4; do h=rr$i---sn-$c.googlevideo.com; ip=$(ipof $h); [ -n "$ip" ] && echo "$h $ip" >> $D/gvws.ips; done; done
cat $D/gvws.ips >> $O
awk '{ print $2 "/32" }' $D/gvws.ips > $D/gvws.ramp
BIG=""; for g in X25519Kyber768Draft00:X25519 X25519MLKEM768:X25519; do $VG $G -c "curl -s -o /dev/null -m 6 --curves $g --interface $W --capath $CA https://ya.ru/" 2>/dev/null && { BIG="$g"; break; }; done
echo "BIG=$BIG варианты: $V" >> $O
args() { ( ZAPRET2_DIR="$M/zapret2"; . $M/lib/zapret.sh; zapret2_scan_args "$1" "$Q" "$2" ); }
up() {
    set -f; $NQ $1 > $D/gvws-nq.log 2>&1 & NP=$!; set +f
    i=0; while [ $i -lt 30 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/gvws-nq.log; do sleep 0.1; i=$((i + 1)); done
    kill -0 $NP 2>/dev/null
}
down() { kill $NP 2>/dev/null; wait $NP 2>/dev/null; NP=""; }
warm() {   # имя адрес: HTTP :80 к стойке, ответ дочитать
    $VG $G -c "curl -s -o /dev/null -m 3 --interface $W -H 'Host: $1' -w '%{http_code}' http://$2/generate_204" 2>/dev/null
}
one() {   # имя адрес [кривые]
    $VG $G -c "curl -s -o /dev/null -m 6 --interface $W --capath $CA ${3:+--curves $3} --resolve $1:443:$2 -w '%{http_code} %{time_appconnect} %{time_total}' https://$1/generate_204; echo \" \$?\"" 2>/dev/null | tr -d '\n'
}
pass() {   # метка аргументы круг режим
    up "$2" || { echo "$(date +%T) $3 $1 nfqws2 не встал" >> $O; down; return; }
    n=0; pids=""
    while read -r h ip; do
        n=$((n + 1))
        if [ "$4" = 2 ]; then
            { printf 'h%s ' "$(warm $h $ip)"; one $h $ip; } > $D/gw.n.$n & pids="$pids $!"
            [ -n "$BIG" ] && { { printf 'h%s ' "$(warm $h $ip)"; one $h $ip $BIG; } > $D/gw.b.$n & pids="$pids $!"; }
        else
            one $h $ip > $D/gw.n.$n & pids="$pids $!"
            [ -n "$BIG" ] && { one $h $ip $BIG > $D/gw.b.$n & pids="$pids $!"; }
        fi
    done < $D/gvws.ips
    wait $pids
    n=0
    while read -r h ip; do
        n=$((n + 1))
        echo "$(date +%T) $3 $1 $h $ip обычный: $(cat $D/gw.n.$n) | большой: $(cat $D/gw.b.$n 2>/dev/null)" >> $O
    done < $D/gvws.ips
    down
    sleep 2
}
k=1
while [ $k -le $N ]; do
    set -- $V; s=$(( (k - 1) % $# )); while [ $s -gt 0 ]; do x=$1; shift; set -- "$@" "$x"; s=$((s - 1)); done
    for v in "$@"; do
        lab=${v%%:*}; r=${v#*:}; st=${r%%:*}; w=${r#*:}
        rf=""; [ "$w" = 1 ] && rf=$D/gvws.ramp
        a=$(args $st $rf); [ -n "$a" ] || { echo "$lab: нет аргументов" >> $O; continue; }
        pass $lab "$a" $k $w
    done
    k=$((k + 1))
done
echo "готово $(date +%T)" >> $O
