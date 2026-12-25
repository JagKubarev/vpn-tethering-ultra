#!/system/bin/sh
# Сторож Meta: раз в 15 с по одному TCP и QUIC через обход; Meta молчит дважды подряд, а Google или Reddit отвечает — разбор: имя или адрес,
# WARP, HTTP, запасные адреса, приёмы (mwave.sh). igwatch.sh [секунд] [разбор — разобрать сразу, для проверки]. Итог — /data/local/tmp/igwatch.log
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; V=$M/bin/vtgid-arm64; C=$M/bin/curl; H=scontent-hel3-1.cdninstagram.com; T=/data/local/tmp; L=$T/igwatch.log
O="-m owner --uid-owner 0 --gid-owner"
rul() { for g in 3986 3983; do $I -t nat $1 OUTPUT $O $g -j RETURN; $I $1 OUTPUT $O $g -p udp --dport 443 -j ACCEPT; done; $I -t nat $1 OUTPUT $O 3996 -p tcp -j RETURN; $I -t mangle $1 VPN_ZAPRET $O 3983 -j RETURN; }
trap 'rul -D 2>/dev/null; echo "СТОП $(date +%T)" >> $L' EXIT; trap 'exit 1' INT TERM HUP
rul -D 2>/dev/null; rul -I
# код ответа и время TLS
c() { g=$1; h=$2; a=$3; u=$4; shift 4; $V $g -c "$C -sk -o /dev/null -m 4 $* --resolve $h:443:$a --resolve $h:80:$a -w '%{http_code}/%{time_appconnect}' $u://$h/favicon.ico" 2>/dev/null; }
ok() { case "$1" in 000*|"") return 1;; esac; return 0; }
# запасные адреса, которые отдают то же имя, из разных сетей Meta: TCP и QUIC через обход
zapas() { for y in 1 2; do w=""; for a in 31.13.72.53 31.13.72.5 31.13.72.8 157.240.205.63 157.240.200.63 157.240.30.63 157.240.13.52 157.240.15.63 57.144.74.192 57.144.150.192 57.144.154.192 57.144.14.192 57.144.152.192; do
 ( echo "Z $(date +%T) tcp $a $(c 3996 $H $a https)" >> $L ) & w="$w $!"; ( echo "Z $(date +%T) quic $a $(c 3986 $H $a https --http3-only)" >> $L ) & w="$w $!"; done; wait $w; done; }
razbor() { sh $T/long.sh 57.144.74.192 31.13.72.53 157.240.205.63 >> $L 2>&1; sh $T/qlong.sh >> $L 2>&1; d=0; while [ $d -lt 3 ]; do d=$((d+1)); w=""
 for x in "обход_имя_Meta 3996 $H https" "обход_имя_ya.ru 3996 ya.ru https" "без_обхода_имя_ya.ru 3983 ya.ru https" "HTTP_порт_80 3983 $H http" "WARP 3983 $H https --interface warp0"; do set -- $x
  for a in 31.13.72.53 57.144.74.192 157.240.205.11; do ( n=$1 g=$2 h=$3 u=$4; shift 4; echo "R $(date +%T) $n $a $(c $g $h $a $u $*)" >> $L ) & w="$w $!"; done; done; wait $w; done
 zapas
 # один раз за запуск — новая сессия у оператора (кнопка «Переподключить сеть»): снимет ли волну. Адреса в журнал не пишем
 if [ ! -f $T/igw.renew ] && ! ok "$(c 3996 $H 157.240.205.63 https)" && ! ok "$(c 3996 $H 57.144.74.192 https)"; then : > $T/igw.renew
  echo "АДРЕС $(date +%T) переподключаю" >> $L; o=$(sh $M/webctl.sh net-renew 2>&1 | tail -1); echo "АДРЕС $(date +%T) готово: ${o%% *}" >> $L
  y=0; while [ $y -lt 12 ]; do y=$((y+1)); echo "Н $(date +%T) meta $(c 3996 $H 157.240.205.63 https) $(c 3996 $H 57.144.74.192 https) google $(c 3996 www.google.com 142.251.150.4 https)" >> $L; sleep 2; done; fi; }
echo "СТАРТ $(date '+%d.%m %T')" >> $L; [ "$2" = "разбор" ] && { razbor; exit 0; }
t0=$(date +%s); bad=0; last=0
while [ $(( $(date +%s)-t0 )) -lt ${1:-10800} ]; do
 # модуль при смене сети пересобирает VPN_ZAPRET — своё правило вернуть
 $I -t mangle -C VPN_ZAPRET $O 3983 -j RETURN 2>/dev/null || $I -t mangle -I VPN_ZAPRET $O 3983 -j RETURN
 net=$(sed -n 's/^net_key=//p' $M/status); T0=$(date +%T); r=$T/igw.$$
 c 3996 $H 31.13.72.53 https > $r.1 & c 3996 www.instagram.com 57.144.74.192 https > $r.2 & c 3986 www.instagram.com 57.144.74.192 https --http3-only > $r.3 & c 3996 www.google.com 142.251.150.4 https > $r.4 & c 3996 www.reddit.com $(ping -c1 -W2 www.reddit.com 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p') https > $r.5 & wait
 a=$(cat $r.1); b=$(cat $r.2); q=$(cat $r.3); g=$(cat $r.4); e=$(cat $r.5); rm -f $r.*
 echo "P $T0 $net meta $a $b quic $q google $g reddit $e" >> $L
 if ! ok "$a" && ! ok "$b" && { ok "$g" || ok "$e"; }; then bad=$((bad+1)); else bad=0; fi
 if [ $bad -ge 2 ] && [ $(( $(date +%s)-last )) -gt 150 ]; then echo "СБОЙ Meta $T0" >> $L; razbor; last=$(date +%s); fi
 [ $bad = 1 ] && sleep 2 || sleep 13; done
