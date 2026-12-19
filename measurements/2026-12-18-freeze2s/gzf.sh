#!/system/bin/sh
# Стенд 18.12 вечер: обрыв через ~2 с после установки TCP (замеры ChatGPT 18.12) на кэше YOTA. Три загрузки по 8 МиБ
# одновременно, у каждой свой gid, своя очередь и свой nfqws2 со стратегией модуля (vt_soft_crck_v6, без малого окна):
#   v6  — как модуль, в TLS имя googlevideo (контроль);
#   dec — то же, но в TLS www.google.com (Host — googlevideo, кэш отдаёт): читает ли «отложенный» анализатор имя;
#   dly — как v6, но ClientHello пропускается только после $NDROP-го пакета соединения (раньше — DROP в mangle
#         OUTPUT, ядро шлёт повтор): ClientHello уходит позже 2 с от SYN — считает ли таймер от SYN.
# Очереди $Q0..$Q0+2, gid 3975/3976/3977, бит connmark 0x08000000 (демон такие не считает). Раздачу не трогает.
# Запуск: N=кругов NDROP=6 sh gzf.sh. Ссылка — $D/url (lk.sh).
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
D=/data/local/tmp/gzf; O=$D/gzf.txt; N=${N:-2}; NDROP=${NDROP:-6}; Q0=${Q0:-213}; IP=${IP:-188.170.166.77}
W=$(grep '^wan=' $M/status | cut -d= -f2); CA=/apex/com.android.conscrypt/cacerts
H=rr2---sn-hxb54vo-v8cs.googlevideo.com; DEC=www.google.com
U=$(cat $D/url); P=${U#https://$H}; [ "$P" != "$U" ] || { echo "ссылка не на $H" >> $O; exit 1; }
G1=3975; G2=3976; G3=3977
I="iptables -w 2 -t mangle"
MK="-o $W -m owner --uid-owner 0 --gid-owner $G1-$G3 -j CONNMARK --set-xmark 0x08000000/0x08000000"
nfq() { echo "-o $W -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner $1 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $2 --queue-bypass"; }
DR="-o $W -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner $G3 -m length --length 120:65535 -m connbytes --connbytes 3:$NDROP --connbytes-dir original --connbytes-mode packets -j DROP"
PIDS=""
clean() {
    for p in $PIDS; do kill $p 2>/dev/null; done
    $I -D POSTROUTING $(nfq $G1 $Q0) 2>/dev/null; $I -D POSTROUTING $(nfq $G2 $((Q0 + 1))) 2>/dev/null; $I -D POSTROUTING $(nfq $G3 $((Q0 + 2))) 2>/dev/null
    $I -D OUTPUT $DR 2>/dev/null; $I -D OUTPUT $MK 2>/dev/null
    iptables -w 2 -t nat -D OUTPUT -m owner --uid-owner 0 --gid-owner $G1-$G3 -p tcp -j RETURN 2>/dev/null
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O
for q in $Q0 $((Q0 + 1)) $((Q0 + 2)); do grep -q "^ *$q " /proc/net/netfilter/nfnetlink_queue && { echo "очередь $q занята" >> $O; exit 1; }; done
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
for k in 0 1 2; do
    A=$( ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 $((Q0 + k)) ) )
    set -f; $NQ $A > $D/nq$k.log 2>&1 & PIDS="$PIDS $!"; set +f
done
sleep 2
for q in $Q0 $((Q0 + 1)) $((Q0 + 2)); do grep -q "^ *$q " /proc/net/netfilter/nfnetlink_queue || { echo "nfqws2 на $q не встал" >> $O; exit 1; }; done
iptables -w 2 -t nat -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner $G1-$G3 -p tcp -j RETURN
$I -I OUTPUT 1 $MK; $I -I OUTPUT 1 $DR
$I -I POSTROUTING 1 $(nfq $G1 $Q0); $I -I POSTROUTING 1 $(nfq $G2 $((Q0 + 1))); $I -I POSTROUTING 1 $(nfq $G3 $((Q0 + 2)))
echo "wan=$W ip=$IP N=$N NDROP=$NDROP $(date +%T)" >> $O
get() {   # gid sni диапазон
    $VG $1 -c "$C -s -o /dev/null -m 25 --interface $W --capath $CA $([ $2 = $DEC ] && echo -k) --resolve $2:443:$IP -H 'Host: $H' -r $3 -w '%{http_code} %{size_download} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{local_port}' 'https://$2$P'; echo \" \$?\"" 2>/dev/null | tr -d '\n'
}
k=1
while [ $k -le $N ]; do
    off=$(( (k % 3) * 8388608 )); rg="$off-$((off + 8388607))"
    get $G1 $H $rg > $D/r1 & a=$!; get $G2 $DEC $rg > $D/r2 & b=$!; get $G3 $H $rg > $D/r3 & c=$!
    wait $a $b $c
    t=$(date +%T)
    echo "R $k $t v6 $(cat $D/r1)" >> $O; echo "R $k $t dec $(cat $D/r2)" >> $O; echo "R $k $t dly $(cat $D/r3)" >> $O
    k=$((k + 1)); sleep 3
done
echo "дропов dly: $($I -L OUTPUT -v -n -x | awk '/GID match 3977/ && /DROP/ {print $1}')" >> $O
echo "готово $(date +%T)" >> $O
