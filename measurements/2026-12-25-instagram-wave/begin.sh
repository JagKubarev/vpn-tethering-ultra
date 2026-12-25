#!/system/bin/sh
# Что фильтр считает началом соединения в волну: сырой TCP (busybox nc) мимо обхода, приветствие TLS с именем max.ru, ответ — в байтах. begin.sh адрес…
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; O="-m owner --uid-owner 0 --gid-owner 3972"; T=/data/local/tmp/bg.$$; mkdir $T; chmod 777 $T; CH=$M/zapret2/blobs/tls_clienthello_max_ru.bin
BB=$(ls /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox 2>/dev/null | head -1)
r1() { $I -t nat $1 OUTPUT $O -p tcp -j RETURN; $I -t mangle $1 VPN_ZAPRET $O -j RETURN; }
trap 'r1 -D 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP; r1 -I
ht() { printf 'GET / HTTP/1.1\r\nHost: max.ru\r\n\r\n'; }
src() { case $1 in сразу) cat $CH;; пауза_3) sleep 3; cat $CH;; пауза_20) sleep 20; cat $CH;; первый_байт_и_пауза_5) head -c1 $CH; sleep 5; tail -c +2 $CH;; половина_и_пауза_5) head -c 300 $CH; sleep 5; tail -c +301 $CH;;
 HTTP) ht;; мусор) head -c 200 /dev/urandom;; мусор_по_байту) k=0; while [ $k -lt 12 ]; do k=$((k+1)); head -c1 /dev/urandom; sleep 0.4; done;; esac; sleep 5; }
echo "НАЧАЛО $(date +%T)"; w=""; for a in $*; do for v in сразу пауза_3 пауза_20 первый_байт_и_пауза_5 половина_и_пауза_5 HTTP мусор мусор_по_байту; do
 ( src $v | $M/bin/vtgid-arm64 3972 -c "$BB nc -w 26 $a 443" > $T/$a.$v 2>/dev/null & sleep 1; p=""; n=0; ak=0
   while [ $n -lt 28 ]; do n=$((n+1)); [ -s $T/$a.$v ] && break; sleep 1; done; echo "Г $a $v ответ $(wc -c < $T/$a.$v) Б за ~$n с" ) & w="$w $!"; done; done
sleep 4; ss -tnie 2>/dev/null | grep -A1 -E "$(echo $* | tr ' ' '|')" | grep -oE '([0-9.]+:443)|bytes_acked:[0-9]+|bytes_sent:[0-9]+|unacked:[0-9]+' | paste -sd' ' | cut -c1-900; wait $w; echo "КОНЕЦ $(date +%T)"
