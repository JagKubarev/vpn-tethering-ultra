#!/system/bin/sh
# Стенд 18.12 ночь (продолжение gzf.sh): порог задержки ClientHello и стойки малого окна. Загрузки по 8 МиБ одновременно,
# у каждого варианта свой gid (3975+i), очередь ($Q0+i) и nfqws2. Варианты (VARS):
#   v6 — стратегия модуля без окна; rw — она же с vt_wssize_ramp (как модуль на стойках из списка);
#   суффикс dN (v6d5, rwd6 …) — ClientHello пропускается с (N+1)-го пакета: пакеты 3..N с данными — DROP в mangle
#   OUTPUT, ядро повторяет (ступени ~0,25 / 0,75 / 1,75 / 3,75 с при N = 3 / 4 / 5 / 6).
# curl: -Y 1 -y 4 — 4 с без данных = обрыв (момент остановки ≈ time_total − 4), -m 60 — медленное не путается с обрывом.
# IPS — адреса по кругу (один на круг, все варианты к нему). Ссылка — $D/url (lk.sh), имя из неё; IP закреплён.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
D=/data/local/tmp/gzf; O=$D/gzf2.txt; N=${N:-2}; Q0=${Q0:-213}; IPS=${IPS:-188.170.166.77}; VARS=${VARS:-"v6 v6d4 v6d5 v6d6"}
W=$(grep '^wan=' $M/status | cut -d= -f2); CA=/apex/com.android.conscrypt/cacerts
U=$(cat $D/url); H=${U#https://}; H=${H%%/*}; P=${U#https://$H}
I="iptables -w 2 -t mangle"; nv=$(echo $VARS | wc -w); GL=3975; GH=$((3975 + nv - 1))
MK="-o $W -m owner --uid-owner 0 --gid-owner $GL-$GH -j CONNMARK --set-xmark 0x08000000/0x08000000"
nfq() { echo "-o $W -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner $1 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $2 --queue-bypass"; }
dr() { echo "-o $W -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner $1 -m length --length 120:65535 -m connbytes --connbytes 3:$2 --connbytes-dir original --connbytes-mode packets -j DROP"; }
PIDS=""; RULES=""
clean() {
    for p in $PIDS; do kill $p 2>/dev/null; done
    echo "$RULES" | while read -r r; do [ -n "$r" ] && $I -D $r 2>/dev/null; done
    $I -D OUTPUT $MK 2>/dev/null
    iptables -w 2 -t nat -D OUTPUT -m owner --uid-owner 0 --gid-owner $GL-$GH -p tcp -j RETURN 2>/dev/null
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O; : > $D/args.txt
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
i=0
for v in $VARS; do
    q=$((Q0 + i)); g=$((3975 + i))
    grep -q "^ *$q " /proc/net/netfilter/nfnetlink_queue && { echo "очередь $q занята" >> $O; exit 1; }
    F=$( ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 $q ) )
    case $v in rw*) T=${F#*--payload=tls_client_hello }; F="${F%%--filter-tcp*} --filter-tcp=443 --out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1 --payload=tls_client_hello $T" ;; esac
    # k* — подделки профиля googlevideo другой «порчей» вместо плохого ack (без паузы): kseq — seq −10000, kmd5 — опция
    # MD5, ksum — плохая сумма, ktls — ClientHello с именем www.google.com (плохой ack, как v6)
    FK="fake:blob=0x00000000:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots"
    case $v in
        kseq*) F=$(echo "$F" | sed "s/$FK/fake:blob=0x00000000:tcp_seq=-10000:repeats=2/") ;;
        kmd5*) F=$(echo "$F" | sed "s/$FK/fake:blob=0x00000000:tcp_md5:repeats=2/") ;;
        ksum*) F=$(echo "$F" | sed "s/$FK/fake:blob=0x00000000:badsum:repeats=2/") ;;
        ktls*) F=$(echo "$F" | sed "s/$FK/fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots/") ;;
    esac
    echo "$v: $(echo "$F" | grep -oE 'googlevideo.com,gvt1.com,googleusercontent.com --payload=tls_client_hello --lua-desync=[^ ]+')" >> $D/args.txt
    set -f; $NQ $F > $D/nq$i.log 2>&1 & PIDS="$PIDS $!"; set +f
    i=$((i + 1))
done
sleep 2
iptables -w 2 -t nat -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner $GL-$GH -p tcp -j RETURN
$I -I OUTPUT 1 $MK
i=0
for v in $VARS; do
    q=$((Q0 + i)); g=$((3975 + i))
    grep -q "^ *$q " /proc/net/netfilter/nfnetlink_queue || { echo "nfqws2 $v на $q не встал: $(head -c 200 $D/nq$i.log)" >> $O; exit 1; }
    r="POSTROUTING $(nfq $g $q)"; $I -I $r; RULES="$RULES
$r"
    case $v in *d[0-9]) r="OUTPUT $(dr $g ${v##*d})"; $I -I $r; RULES="$RULES
$r" ;; esac
    i=$((i + 1))
done
echo "wan=$W host=$H vars=$VARS ips=$IPS N=$N $(date +%T)" >> $O
get() {   # gid ip диапазон; у стойки своя ссылка $D/url_<ip> (lk2.sh: её имя из mn), иначе общая
    local u="https://$H$P" h="$H"
    [ -s $D/url_$2 ] && { u=$(cat $D/url_$2); h=${u#https://}; h=${h%%/*}; }
    $VG $1 -c "$C -s -o /dev/null -m ${TMO:-60} -Y 1 -y 4 --interface $W --capath $CA --resolve $h:443:$2 -r $3 -w '%{http_code} %{size_download} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{local_port}' '$u'; echo \" \$?\"" 2>/dev/null | tr -d '\n'
}
set -- $IPS; nip=$#
k=1
while [ $k -le $N ]; do
    j=$(( (k - 1) % nip + 1 )); ip=$(eval echo \${$j})
    off=$(( (k % 3) * 8388608 )); rg="$off-$((off + ${LEN:-8388608} - 1))"
    i=0; pids=""
    for v in $VARS; do get $((3975 + i)) $ip $rg > $D/r$i & pids="$pids $!"; i=$((i + 1)); done
    wait $pids
    t=$(date +%T); i=0
    for v in $VARS; do echo "R $k $t $v $ip $(cat $D/r$i)" >> $O; i=$((i + 1)); done
    k=$((k + 1)); sleep 3
done
echo "готово $(date +%T)" >> $O
