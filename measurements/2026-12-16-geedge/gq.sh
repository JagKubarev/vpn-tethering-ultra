#!/system/bin/sh
# Стенд 16.12 «имя Google по квоте». Штраф после подделки с www.google.com (10.12: через 15–100 мин молчат фронты API
# и всё соединение) по модели Geedge — от аналитики журналов по окну, то есть от числа таких потоков, а не от самого имени.
# Свои nfqws2: V (очередь 209) — v6 как есть; G (210) — та же v6, но в подделке ClientHello www.google.com вместо max.ru.
# Каждые STEP с — запрос к youtubei.googleapis.com на фронт API (по кругу из DoH). Фазы (PH):
#   g — всё через G; q — через G первые QK за QW с, остальное через V; v — всё через V (контроль: сама нагрузка).
# Перед фазой — net-renew (новый адрес: штраф привязан к адресу). Раз в минуту — канарейки: youtubei через V и ya.ru.
# Пробы с connmark 0x08000000 (+ свои 0x01000000, у G ещё 0x00800000) — мимо очереди демона и проверки модуля, его отказы фронтам от них не ставятся; gid 3984/3985 мимо AdGuard.
# Итог: $O, строка на запрос: время фаза метка адрес код t_connect t_appconnect rc. Стоп: touch $D/gq.stop
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb
D=/data/local/tmp/dq1; O=${O:-$D/gq.txt}
CA=/apex/com.android.conscrypt/cacerts
VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
GV=3984; GG=3985   # не 3986: это группа проверки модуля (scan.sh SCAN_GID) — 16.12 днём наши правила ловили её запросы
PH=${PH:-"g q v"}; DUR=${DUR:-3000}; STEP=${STEP:-10}; QK=${QK:-3}; QW=${QW:-600}
H=youtubei.googleapis.com
CB="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"
W=""; NPV=""; NPG=""
rules() {   # $1: -I или -D, на текущий $W
    a=$1
    iptables -w 2 -t nat $a OUTPUT -m owner --uid-owner 0 --gid-owner $GV -p tcp -j RETURN
    iptables -w 2 -t nat $a OUTPUT -m owner --uid-owner 0 --gid-owner $GG -p tcp -j RETURN
    iptables -w 2 -t mangle $a OUTPUT -o $W -m owner --uid-owner 0 --gid-owner $GV -j CONNMARK --set-xmark 0x09000000/0x09800000
    iptables -w 2 -t mangle $a OUTPUT -o $W -m owner --uid-owner 0 --gid-owner $GG -j CONNMARK --set-xmark 0x09800000/0x09800000
    iptables -w 2 -t mangle $a VPN_ZAPRET -m connmark --mark 0x08000000/0x08000000 -j RETURN
    iptables -w 2 -t mangle $a POSTROUTING -o $W -m connmark --mark 0x09800000/0x09800000 -p tcp --dport 443 $CB -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 210 --queue-bypass
    iptables -w 2 -t mangle $a POSTROUTING -o $W -m connmark --mark 0x09000000/0x09800000 -p tcp --dport 443 $CB -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 209 --queue-bypass
    iptables -w 2 -t mangle $a PREROUTING -i $W -m connmark --mark 0x09800000/0x09800000 -p tcp --sport 443 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -j NFQUEUE --queue-num 210 --queue-bypass
    iptables -w 2 -t mangle $a PREROUTING -i $W -m connmark --mark 0x09000000/0x09800000 -p tcp --sport 443 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -j NFQUEUE --queue-num 209 --queue-bypass
}
rules_on() { [ -n "$W" ] && rules -D 2>/dev/null; W=$(grep '^wan=' $M/status | cut -d= -f2); rules -I; }
# демон после смены сети пересобирает VPN_ZAPRET — наш RETURN мог пропасть
ensure() {
    iptables -w 2 -t mangle -C VPN_ZAPRET -m connmark --mark 0x08000000/0x08000000 -j RETURN 2>/dev/null || { echo "$(date +%T) правила заново" >> $O; rules_on; return; }
    # проверка модуля (scan.sh, очередь 203) ставит своё правило по биту 0x08000000 первым — наши пробы ушли бы к ней
    # (16.12 ночью так и было). Наверх — заново; отметка в итоге = время проверки модуля
    # AdGuard после перезапуска встаёт выше в nat OUTPUT — пробы уходили к нему (16.12 09:18–09:33: connect 1 мс, rc 60)
    iptables -w 2 -t nat -S OUTPUT | grep -nE "gid-owner $GV .*RETURN|ADGUARD" | head -1 | grep -q "gid-owner" || {
        echo "$(date +%T) nat: AdGuard выше нашего — поднимаю" >> $O; rules -D 2>/dev/null; rules -I; return; }
    for c in POSTROUTING PREROUTING; do
        iptables -w 2 -t mangle -S $c | sed -n 2p | grep -q "queue-num 2[01][09]" && continue
        echo "$(date +%T) проверка модуля: её правило выше нашего в $c — поднимаю" >> $O
        rules -D 2>/dev/null; rules -I; return
    done
}
clean() {
    [ -n "$NPV" ] && kill $NPV 2>/dev/null; [ -n "$NPG" ] && kill $NPG 2>/dev/null
    [ -n "$W" ] && rules -D 2>/dev/null
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O; rm -f $D/gq.stop
for q in 209 210; do grep -q "^ *$q " /proc/net/netfilter/nfnetlink_queue && { echo "очередь $q занята" >> $O; exit 1; }; done
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
FV=$( ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 209 ) )
[ -n "$FV" ] || { echo "нет аргументов" >> $O; exit 1; }
case "$FV" in *"blob=tls_max:repeats=2:tcp_ts=-10000"*) ;; *) echo "в v6 нет подделки tls_max — G не собрать" >> $O; exit 1 ;; esac
FG=$(echo "$FV" | sed 's/--qnum=209/--qnum=210/; s/blob=tls_max:repeats=2:tcp_ts=-10000/blob=tls_google:repeats=2:tcp_ts=-10000/')
echo "=== старт $(date '+%d.%m %T') PH=$PH DUR=$DUR STEP=$STEP QK=$QK QW=$QW" >> $O
echo "G: $(echo "$FG" | grep -oE 'fake:blob=tls_google:repeats=2[^ ]*')" >> $O
rules_on
set -f; $NQ $FV > $D/gq-v.log 2>&1 & NPV=$!; $NQ $FG > $D/gq-g.log 2>&1 & NPG=$!; set +f
sleep 2; kill -0 $NPV && kill -0 $NPG || { echo "nfqws2 не встал: $(head -c 300 $D/gq-v.log $D/gq-g.log)" >> $O; exit 1; }
fronts() {
    i=0; while [ $i -lt 4 ]; do
        $VG $GV -c "curl -s -m 6 --capath $CA -H accept:application/dns-json 'https://1.1.1.1/dns-query?name=$H&type=A'" | grep -oE '"data":"[0-9.]+"' | grep -oE '[0-9.]+'
        i=$((i + 1)); sleep 1
    done | awk '!s[$0]++' | tr '\n' ' '
}
probe() {   # фаза метка gid адрес имя
    r=$($VG $3 -c "curl -s -o /dev/null -m 8 --connect-timeout 5 --capath $CA --resolve $5:443:$4 -w '%{http_code} %{time_connect} %{time_appconnect}' https://$5/generate_204; echo \" \$?\"")
    echo "$(date +%T) $1 $2 $4 $r" >> $O
}
for ph in $PH; do
    [ -f $D/gq.stop ] && break
    echo "--- фаза $ph $(date +%T): net-renew" >> $O
    [ -n "$NORENEW" ] || { sh $M/webctl.sh net-renew >> $O 2>&1; sleep 40; }
    i=0
    while [ $i -lt 12 ] && ! $VG $GV -c "curl -s -o /dev/null -m 5 --capath $CA https://ya.ru/"; do sleep 5; i=$((i + 1)); done
    rules_on
    F=$(fronts); [ -n "$F" ] || F="142.250.74.10"
    echo "--- фаза $ph $(date +%T) wan=$W фронты: $F" >> $O
    set -- $F; NF=$#
    t0=$(date +%s); k=0; GTS=""; lastc=0
    while [ $(( $(date +%s) - t0 )) -lt $DUR ] && [ ! -f $D/gq.stop ]; do
        ensure
        now=$(date +%s)
        n=$(( k % NF + 1 )); ip=$(eval echo \${$n})
        case $ph in
            g) tag=G ;;
            v) tag=V ;;
            q) GTS=$(for t in $GTS; do [ $((now - t)) -lt $QW ] && echo $t; done | tr '\n' ' ')
               if [ $(echo $GTS | wc -w) -lt $QK ]; then tag=G; GTS="$GTS $now"; else tag=V; fi ;;
        esac
        [ $tag = G ] && g=$GG || g=$GV
        probe $ph $tag $g $ip $H &
        if [ $((now - lastc)) -ge 60 ]; then
            lastc=$now
            probe $ph Vc $GV $(eval echo \${$(( (k + 1) % NF + 1 ))}) $H &
            probe $ph Y $GV 77.88.55.242 ya.ru &
        fi
        k=$((k + 1))
        kill -0 $NPV && kill -0 $NPG || { echo "$(date +%T) nfqws2 упал" >> $O; break 2; }
        sleep $STEP
    done
    sleep 10   # хвост проб (не wait: он ждал бы и nfqws2)
done
echo "--- конец $(date +%T)" >> $O
[ -n "$NORENEW" ] || sh $M/webctl.sh net-renew >> $O 2>&1
echo "=== готово $(date '+%d.%m %T')" >> $O
