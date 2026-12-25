#!/system/bin/sh
# Каждое приложение дважды: «как сейчас» и «правка» (plfix.sh), порядок через раз; между — удаление. plab2.sh МАКС_СЕК пакеты…
cd /data/local/tmp; mx=$1; shift; L=vpn_tether.log; k=0
off() { pp=$(pgrep -f "^sh /data/local/tmp/plfix.sh"); [ -n "$pp" ] && kill $pp; sleep 1; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; mkdir -p plb
for app in "$@"; do pm path $app >/dev/null 2>&1 && { echo "$app уже стоит — не трогаю"; continue; }
 k=$((k+1)); [ $((k%2)) = 1 ] && o="a b" || o="b a"
 for m in $o; do b=$(dumpsys battery | awk '/level:/{print $2}'); [ "$b" -ge 1 ] || { echo "заряд $b % — стоп"; exit; }
  off; t="как сейчас"; [ $m = b ] && { t="правка"; setsid sh /data/local/tmp/plfix.sh >/dev/null 2>&1 </dev/null & sleep 4; [ $(iptables -t mangle -S VPN_ZAPRET | grep -c "queue-num 283") = 3 ] || t="ПРАВКА НЕ ВСТАЛА"; }
  n0=$(grep -c "Play:" $L); x=$(sh /data/local/tmp/pl.sh $mx $app); d=$(grep "Play:" $L | tail -n +$((n0+1)))
  echo "$t | $x | запросов без ответа $(echo "$d" | grep -c "без ответа"), на середине $(echo "$d" | grep -c "на середине") | наибольшая пауза $(awk '$2<20{c=$1-p; if(!s)s=p; if($1-s>g)g=$1-s} $2>=20{s=0} {p=$1} END{print g+0}' plb/$app.t 2>/dev/null) с | заряд $b"
  grep -qx $app plb/mine && pm uninstall $app >/dev/null 2>&1; sleep 1; done; done
