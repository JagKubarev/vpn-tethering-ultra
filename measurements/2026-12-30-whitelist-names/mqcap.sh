# mqcap.sh — скорость живого MASQUE (warp0) с каждым именем: UDP (подделка перед QUIC) и TCP (HTTP/2), два круга, второй в обратном порядке.
# Настройки и файлы имён возвращает сам. Страна выхода на время замера снята (подъём 3 с вместо 14). Окно — 1,5–4,5 с закачки. PU, PT — порты UDP и TCP (без них 1701)
M=/data/adb/modules/vpn-to-hotspot-usb; K=/data/adb/vpn_tether.conf; S=/data/adb/vpn_tether_mq_h2sni; F=/data/adb/vpn_tether_mq_fake; L=/data/local/tmp/vpn_tether.log
VG=$(ls $M/bin/vtgid-arm* | head -1); C=$M/bin/curl; O=$(head -1 $F 2>/dev/null); HS=$(head -1 $S 2>/dev/null)
[ -e $K.capbak ] && { echo "$K.capbak уже есть"; exit 1; }; cp -p $K $K.capbak || exit 1
trap 'cat $K.capbak > $K && rm -f $K.capbak; if [ -n "$O" ]; then echo "$O" > $F; else rm -f $F; fi; if [ -n "$HS" ]; then echo "$HS" > $S; else rm -f $S; fi; sh $M/webctl.sh apply >/dev/null; exit' INT TERM HUP EXIT
rx() { cat /sys/class/net/warp0/statistics/rx_bytes 2>/dev/null || echo 0; }
one() {   # вид имя первый
  l0=$(wc -l < $L); if [ "$3" = 1 ]; then sh $M/webctl.sh apply; else sh $M/webctl.sh warp-reconnect; fi >/dev/null
  i=0; while [ $i -lt 100 ]; do tail -n +$((l0+1)) $L | grep -q "masque поднят" && break; sleep 0.3; i=$((i+1)); done
  $VG 3999 -c "$C -s -o /dev/null -m 6 -w '%{http_code}' --interface warp0 'https://speed.cloudflare.com/__down?bytes=20000000'" </dev/null >/data/local/tmp/capc 2>&1 & J=$!
  sleep 1.5; a=$(rx); u=$(cut -d' ' -f1 /proc/uptime); sleep 3; b=$(rx); w=$(cut -d' ' -f1 /proc/uptime); wait $J
  if [ $1 = UDP ]; then now=$(cat $F); else now=$(cat $S); fi
  echo "$(date +%T)|$1|$2|$(awk -v a=$a -v b=$b -v u=$u -v w=$w 'BEGIN{printf "%.1f",(b-a)*8/(w-u)/1e6}')|$(grep '^warp_mq_via' $M/status)|$(grep '^warp_colo' $M/status)|в файле $now|код $(cat /data/local/tmp/capc)"
}
U="vt_mq_q0 vt_mq_q1 vt_mq_q2 vt_mq_q3 vt_mq_q4"; T="www.apple.com www.google.com ya.ru ozon.ru mail.ru 2gis.ru www.libreview.io"
rev() { r=""; for x in $*; do r="$x $r"; done; echo $r; }
sh $M/webctl.sh set WARP_COUNTRY "" >/dev/null
for k in 1 2; do
  sh $M/webctl.sh set WARP_MASQUE_H2 0 >/dev/null; sh $M/webctl.sh set WARP_MASQUE_PORT ${PU:-1701} >/dev/null; n=1; for x in $U; do echo $x > $F; one UDP $x $n; n=0; done
  sh $M/webctl.sh set WARP_MASQUE_H2 1 >/dev/null; sh $M/webctl.sh set WARP_MASQUE_PORT ${PT:-1701} >/dev/null; n=1; for x in $T; do echo $x > $S; one TCP $x $n; n=0; done
  U=$(rev $U); T=$(rev $T)
done
rm -f /data/local/tmp/capc
