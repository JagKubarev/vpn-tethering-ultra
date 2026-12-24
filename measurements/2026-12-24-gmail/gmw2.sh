#!/system/bin/sh
# Сторож Gmail 24.12: раз в STEP с — почта на 443 и IMAP 993, каждый адрес одновременно без обхода (r) и с обходом (z). Отвечает на
# вопрос: в волну ТСПУ спасает ли обход порт 993. Обход 993 — своя копия nfqws2 со стратегией модуля (очередь 271), модуль не меняется.
# sh gmw2.sh ЧАСОВ [STEP]; стоп: kill $(cat /data/local/tmp/gmw2.pid) — правила снимаются сами. Строка: время|сеть|имя адрес r=… z=…|…
# Значения: секунды до конца TLS; МОЛЧ — TCP есть, TLS нет до тайм-аута; НЕТ — нет и TCP; ОТКАЗ — соединение оборвано
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; V=$M/bin/vtgid-arm64; D=/data/local/tmp; O=$D/gmw2.txt; PF=$D/gmw2.pid; Q=271
[ -f $PF ] && kill -0 "$(cat $PF)" 2>/dev/null && { echo "уже идёт"; exit 1; }
grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && { echo "очередь $Q занята"; exit 1; }
I="iptables -w 2"; GR=3985; GZ=3984; NP=""; STEP=${2:-60}
RQ="POSTROUTING -p tcp --dport 993 -m owner --gid-owner $GZ -m mark ! --mark 0x40000000/0x40000000 -m connbytes --connbytes 1:40 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num $Q --queue-bypass"
RR="VPN_ZAPRET -m owner --gid-owner $GR -j RETURN"
mk() { echo "OUTPUT -p tcp -m owner --uid-owner 0 --gid-owner $1 -j CONNMARK --set-xmark 0x8000000/0x8000000"; }   # проверка: демон не отказывает адресам из-за неё
nt() { echo "OUTPUT -p tcp -m owner --uid-owner 0 --gid-owner $1 -j RETURN"; }
off() { trap '' INT TERM HUP; for g in $GR $GZ; do while $I -t nat -D $(nt $g); do :; done; while $I -t mangle -D $(mk $g); do :; done; done
  while $I -t mangle -D $RR; do :; done; while $I -t mangle -D $RQ; do :; done; [ -n "$NP" ] && kill $NP; rm -f $PF $D/gmw2.t.*; }
trap 'off 2>/dev/null' EXIT; trap 'exit 0' INT TERM HUP
echo $$ > $PF
# каждый круг: AdGuard и демон пересоздают правила, наше должно стоять выше перехода AdGuard
rules() { for g in $GR $GZ; do
    $I -t nat -S OUTPUT | awk -v g="gid-owner $g -j RETURN" 'index($0, g) { m = 1 } /-j ADGUARD_OUTPUT$/ { exit } END { exit !m }' || { while $I -t nat -D $(nt $g); do :; done; $I -t nat -I $(nt $g | sed 's/OUTPUT/OUTPUT 1/'); }
    $I -t mangle -C $(mk $g) || $I -t mangle -A $(mk $g); done
  $I -t mangle -S VPN_ZAPRET | sed -n 2p | grep -q "gid-owner $GR " || { while $I -t mangle -D $RR; do :; done; $I -t mangle -I VPN_ZAPRET 1 ${RR#VPN_ZAPRET }; }
  $I -t mangle -C $RQ || $I -t mangle -I $(echo "$RQ" | sed 's/POSTROUTING/POSTROUTING 1/'); } 2>/dev/null
# копия nfqws2: общая часть аргументов модуля + профиль TLS по адресам (первый с портами 443,1984,5222), порт — 993, списки адресов не нужны
for p in $(pidof nfqws2-arm64); do tr '\0' '\n' < /proc/$p/cmdline | grep -qx -e '--qnum=200' && tr '\0' '\n' < /proc/$p/cmdline > $D/gmw2.t.a; done
[ -s $D/gmw2.t.a ] || { echo "nfqws2 модуля не найден"; exit 1; }
# («:» в --uid=0:3998 nfqws2 затирает у себя в cmdline нулём — собираем обратно)
A=$(awk -v q=$Q '/^--filter-/ { g = 1 } !g { if ($0 ~ /^--qnum=/) $0 = "--qnum=" q; if ($0 == "--uid=0") $0 = "--uid=0:3998"; if ($0 != "3998") print; next }
  /^--new/ { on = 0 } /^--filter-tcp=443,1984,5222$/ && !d { d = 1; on = 1; print "--filter-tcp=993"; next } on && !/^--(host|ip)(list|set)/ { print }
  END { print "--new"; print "--filter-tcp=993"; print "--payload=empty"; print "--lua-desync=synack:repeats=2" }' $D/gmw2.t.a)
set -f; $A > $D/gmw2.t.nq 2>&1 & NP=$!; set +f; sleep 1.2
kill -0 $NP 2>/dev/null || { echo "nfqws2 не запустился:"; tail -n 3 $D/gmw2.t.nq; exit 1; }
ip4() { ping -c 1 -W 2 $1 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'; }
one() { # файл группа имя порт адрес
  o=$($V $2 -c "$C -s -k -o /dev/null -m 8 --resolve $3:$4:$5 -w '%{time_connect} %{time_appconnect}' 'https://$3:$4/'" 2>/dev/null); rc=$?
  echo "$o $rc" | awk '{ if ($2 + 0 > 0) printf "%.2f", $2; else if ($1 + 0 == 0) printf "НЕТ%s", ($3 == 7 ? "7" : ""); else printf "%s", ($3 == 28 ? "МОЛЧ" : "ОТКАЗ" $3) }' > $1; }
gcm() { dumpsys activity service com.google.android.gms/.gcm.GcmService 2>/dev/null | awk '/connects=/ { match($0, /connects=[0-9]+/); c = substr($0, RSTART + 9, RLENGTH - 9) } /Is client connected/ { k = $NF } END { print k "/" c }'; }
echo "== старт $(date '+%d.%m %T') шаг $STEP с, стратегия $(sed -n 's/^zapret2_strategy=//p' $M/status)" >> $O
END=$(( $(date +%s) + $1 * 3600 )); n=0; F=""
while [ $(date +%s) -lt $END ]; do
  kill -0 $NP 2>/dev/null || { echo "$(date '+%d.%m %T') своя nfqws2 умерла — стоп" >> $O; exit 1; }
  rules; t0=$(date +%s); [ $((n % 10)) = 0 ] && F=$(gcm); n=$((n + 1)); L=""; k=0
  for h in mail.google.com:443 gmail.googleapis.com:443 imap.gmail.com:993; do k=$((k + 1))
    ( a=$(ip4 ${h%:*}); [ -n "$a" ] || { echo "$h нет-адреса" > $D/gmw2.t.$k; exit; }
      one $D/gmw2.t.${k}r $GR ${h%:*} ${h#*:} $a & one $D/gmw2.t.${k}z $GZ ${h%:*} ${h#*:} $a & wait
      echo "$h $a r=$(cat $D/gmw2.t.${k}r) z=$(cat $D/gmw2.t.${k}z)" > $D/gmw2.t.$k ) & P="$P $!"; done
  ( one $D/gmw2.t.y $GR ya.ru 443 77.88.55.242 ) & P="$P $!"
  wait $P; P=""
  echo "$(date '+%d.%m %T')|$(sed -n 's/^wan=//p' $M/status)|$(cat $D/gmw2.t.1)|$(cat $D/gmw2.t.2)|$(cat $D/gmw2.t.3)|ya $(cat $D/gmw2.t.y)|fcm $F" >> $O
  s=$((STEP - $(date +%s) + t0)); [ $s -gt 0 ] && { sleep $s & wait $!; }
done
