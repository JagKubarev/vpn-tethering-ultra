#!/system/bin/sh
# «Монетка» стоек googlevideo по часам: доля новых соединений без малого окна, где сервер ответил на ClientHello.
#   coin.sh once        — один прогон (~20 с): 16 стоек × 4 соединения + 4 к www.google.com (контроль)
#   coin.sh watch ДО    — прогон раз в 20 мин (на :07, :27, :47) до времени ДО (секунды epoch)
# Свои: gid 3985, очередь 209, метка 0x08000000 (демон такие соединения не учитывает). Модуль не трогает.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/vtcoin; O=$D/out; mkdir -p $D
Q=209; G=3985; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64; CA=/apex/com.android.conscrypt/cacerts
H=rr1---sn-5go7yner.googlevideo.com
RACKS="173.194.151.69 173.194.160.163 173.194.164.210 173.194.164.245 74.125.104.199 74.125.108.101 74.125.110.138 74.125.110.166 74.125.111.117 74.125.154.197 74.125.99.101 74.125.13.132 173.194.182.100 173.194.6.228 209.85.226.100 74.125.8.132"
NP=""; W=""
rules() {   # -I | -D
    n=1; [ "$1" = -D ] && n=""
    iptables -w 2 -t nat $1 OUTPUT $n -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN 2>/dev/null
    iptables -w 2 -t mangle $1 OUTPUT $n -o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000 2>/dev/null
    iptables -w 2 -t mangle $1 VPN_ZAPRET $n -m connmark --mark 0x08000000/0x08000000 -m owner --gid-owner $G -j RETURN 2>/dev/null
    iptables -w 2 -t mangle $1 POSTROUTING $n -o $W -m connmark --mark 0x08000000/0x08000000 -m owner --gid-owner $G -p tcp --dport 443 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass 2>/dev/null
}
clean() { trap '' INT TERM HUP; [ -n "$NP" ] && kill $NP 2>/dev/null; NP=""; [ -n "$W" ] && rules -D; W=""; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
one() { $VG $G -c "curl -s -o /dev/null -m 4 --interface $W --capath $CA --resolve $1:443:$2 -w '$2 %{http_code} %{time_connect} %{time_appconnect}\n' https://$1/generate_204" 2>/dev/null; }
once() {
    W=$(sed -n 's/^wan=//p' $M/status); [ -n "$W" ] || { echo "$(date '+%d.%m %T') нет сети" >> $O; return; }
    a=$( ZAPRET2_DIR="$M/zapret2"; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6_mix "$Q" "" )
    [ -n "$a" ] || { echo "нет аргументов" >> $O; W=""; return; }
    set -f; $NQ $a > $D/nq.log 2>&1 & NP=$!; set +f
    i=0; while [ $i -lt 30 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/nq.log; do sleep 0.1; i=$((i + 1)); done
    kill -0 $NP 2>/dev/null || { echo "nfqws2 не встал" >> $O; clean; return; }
    rules -I; : > $D/r; p=""
    for k in 1 2 3 4; do
        for ip in $RACKS; do one $H $ip >> $D/r & p="$p $!"; done; one www.google.com 142.251.1.99 >> $D/r & p="$p $!"
        wait $p; p=""
    done
    clean
    echo "$(date '+%d.%m %T') $(sed -n 's/^wan=/wan=/p' $M/status) $(awk '$1 == "142.251.1.99" { c += $2 != "000"; cn++; next }
        { n++; if ($4 + 0 > 0) ok++; if ($4 + 0 > 0) r[$1]++; else r[$1] += 0 }
        END { for (x in r) { s = s " " x "=" r[x]; if (!r[x]) dead++; if (r[x] == 4) full++ }
              printf "ответили %d/%d мёртвых %d полных %d контроль %d/%d |%s", ok, n, dead, full, c, cn, s }' $D/r)" >> $O
}
case "$1" in
    once) once; tail -1 $O ;;
    watch) echo $$ > $D/pid; while [ "$(date +%s)" -lt "$2" ]; do m=$(date +%M); case "$m" in 07|27|47) once; sleep 65 ;; esac; sleep 15; done ;;
esac
