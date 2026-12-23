#!/system/bin/sh
# Сторож молчащих стоек: модуль записал «запрос без ответа» — сразу по 3 запроса этой стойке тремя путями разом: гонка TCP (race),
# TCP без гонки (mod), QUIC с разведкой порта (quic, свой vtqrace). Запрос — POST 3700 Б, как у плеера; любой код HTTP = ответила.
# sh vtsw.sh on [ЧАСОВ] | off | status. Сети /28 — не чаще раза в 10 мин, не больше 80 событий. Модуль не меняет; после перезагрузки не встаёт
D=/data/local/tmp/vtsw; M=/data/adb/modules/vpn-to-hotspot-usb; I="/system/bin/iptables -w 2"; VG=$M/bin/vtgid-arm64
L=${L:-/data/local/tmp/vpn_tether.log}; O=$D/out; H=r4---sn-4g5edndz.googlevideo.com; QP=""
clean() { [ -n "$QP" ] && kill $QP 2>/dev/null; QP=""
 $I -t nat -D OUTPUT -p tcp --dport 443 -m owner --gid-owner 3971 -j REDIRECT --to-ports 5358 2>/dev/null
 $I -t nat -D OUTPUT -p udp --dport 443 -m owner --gid-owner 3976 -j REDIRECT --to-ports 5372 2>/dev/null
 $I -t nat -D OUTPUT -m owner --gid-owner 3971-3972 -j RETURN 2>/dev/null
 $I -t mangle -D OUTPUT -p tcp -m owner --gid-owner 3971-3972 -j CONNMARK --set-xmark 0x08000000/0x08000000 2>/dev/null; }
q() { a=$2; c="$D/curl -s -k -m 5 --data-binary @$D/body -o /dev/null --resolve $H:443:$a -w '%{http_code} %{time_appconnect} %{time_total}' https://$H/videoplayback"
 case $1 in race) g=3971; o=--http1.1 ;; mod) g=3972; o="--http1.1 --interface $W" ;; quic) g=3976; o=--http3-only ;; esac
 echo "R $(date +%s) $1 $a $($VG $g -c "$c $o" 2>/dev/null)" >> $O; }
# связь: 3 пинга 77.88.8.8, печатает сколько дошло (метро: обрыв не должен выглядеть молчанием стойки)
link() { ping -c 3 -i 0.3 -W 2 ${PH:-77.88.8.8} 2>/dev/null | sed -n 's/.* \([0-9]*\) received.*/\1/p' | grep . || echo 0; }
event() {   # 1 — проверка не состоялась, стойку можно брать снова
 W=$(ip route get 77.88.8.8 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1); case "$W" in ''|tun*|warp*|wg*) return 1 ;; esac
 ps -A -o ARGS | grep -q '[z]apret/scan.sh' && return 1
 l0=$(link); [ "$l0" -ge 2 ] || { echo "N $(date +%s) $1 нет связи" >> $O; return 1; }
 echo "E $(date +%s) $(date +%T) $1" >> $O
 $VG 3989 -c "exec /data/local/tmp/vtq/vtqrace $W 5372 8 500 16 1" >> $D/q.log 2>&1 & QP=$!
 $I -t mangle -I OUTPUT 1 -p tcp -m owner --gid-owner 3971-3972 -j CONNMARK --set-xmark 0x08000000/0x08000000
 $I -t nat -I OUTPUT 1 -m owner --gid-owner 3971-3972 -j RETURN
 $I -t nat -I OUTPUT 1 -p udp --dport 443 -m owner --gid-owner 3976 -j REDIRECT --to-ports 5372
 $I -t nat -I OUTPUT 1 -p tcp --dport 443 -m owner --gid-owner 3971 -j REDIRECT --to-ports 5358
 sleep 0.3; n=0; while [ $n -lt 3 ]; do n=$((n+1)); p=""; for m in race mod quic; do q $m $1 & p="$p $!"; done; wait $p; done; clean; echo "L $(date +%s) $1 связь до $l0/3 после $(link)/3" >> $O; }
hits() { tail -n 60 $L 2>/dev/null | sed -n 's/^\[\([0-9:]*\)\] YouTube: \([0-9.]*\) — запрос без ответа.*/\1 \2/p' | grep -v ' 188\.170\.'; }
alive() { [ -s $D/pid ] && grep -q vtsw /proc/$(cat $D/pid)/cmdline 2>/dev/null; }
case "$1" in
on) alive && { echo "уже стоит"; exit 0; }; mkdir -p $D; cp $M/bin/curl $D/curl; head -c 3700 /dev/zero | tr '\0' a > $D/body; chmod 755 $D $D/curl; chmod 644 $D/body
 setsid sh "$0" run $(($(date +%s) + ${2:-24} * 3600)) </dev/null >> $D/err 2>&1 & sleep 2; sh "$0" status ;;
run) echo $$ > $D/pid; echo -1000 > /proc/$$/oom_score_adj; trap 'clean; rm -f /data/local/tmp/vtsw/pid' EXIT; trap 'exit 1' INT TERM HUP
 echo "$2" > $D/end; hits > $D/seen; ev=0; : > $D/nets
 while [ $(date +%s) -lt $2 ] && [ $ev -lt 80 ]; do sleep 3; hits > $D/now; new=$(grep -vxF -f $D/seen $D/now); [ -s $D/seen ] || new=$(cat $D/now); cp $D/now $D/seen; [ -n "$new" ] || continue
  for a in $(echo "$new" | awk '!s[$2]++ {print $2}' | head -n 3); do t=$(date +%s); k=${a%.*}.$((${a##*.} / 16))
   [ -n "$(awk -v k=$k -v t=$t '$1 == k && t - $2 < 600' $D/nets)" ] && continue
   event $a && { echo "$k $t" >> $D/nets; ev=$((ev+1)); }; done
  sleep 6; hits > $D/seen; done ;;   # свои запросы тоже попадают в журнал модуля — не принимать их за новое событие
off) alive && kill $(cat $D/pid); n=0; while alive && [ $n -lt 30 ]; do sleep 1; n=$((n+1)); done; alive && echo "ещё работает" || echo "снят" ;;
status) alive && echo "стоит до $(date -d @$(cat $D/end) '+%d.%m %T')" || echo "не стоит"; cat $D/err; echo "событий $(grep -c ^E $O 2>/dev/null)"; tail -n 9 $O 2>/dev/null ;;
esac
