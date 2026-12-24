# busybox sh tp.sh ПОРТ_SOCKS РЕЖИМ [СОЕДИНЕНИЙ] — старый hev (модуль) и новый (./new) рядом с рабочим; режим: loc (srv.py на ПК) | fx (рабочий vtfox)
# curl с портом источника 21000+ -> старый (:18188), 22000+ -> новый (:18288): метка в OUTPUT, TPROXY в PREROUTING; порты ниже диапазона приложений
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/vthev; cd $T || exit 1; O=$(ls $M/bin/hev-socks5-tproxy-arm* | head -n 1); VG=$(ls $M/bin/vtgid-arm* | head -n 1)
C=$(ls $M/bin/curl /system/bin/curl 2>/dev/null | head -n 1); MK=0x4000000; I="iptables -w 2 -t mangle"; G=3999; N=${3:-150}
fin() { $I -D PREROUTING -j VTHEV_I; $I -D OUTPUT -j VTHEV_O; for c in VTHEV_I VTHEV_O; do $I -F $c; $I -X $c; done; [ -n "$R" ] && { /system/bin/ip rule del pref 2989; /system/bin/ip route flush table 3977; }; kill $P1 $P2; } 2>/dev/null
trap fin EXIT; trap 'exit 1' INT TERM HUP
run() { printf 'main:\n  workers: 1\nsocks5:\n  port: %s\n  address: 127.0.0.1\n  udp: tcp\ntcp:\n  port: %s\n  address: 127.0.0.1\nmisc:\n  log-file: %s/log.%s\n  log-level: warn\n  limit-nofile: 8192\n  connect-timeout: 8000\n' $S $2 $T $2 > c$2.yml; $1 $T/c$2.yml > out.$2 2>&1 & }
S=$1; run $O 18188; P1=$!; run ./new 18288; P2=$!
/system/bin/ip rule | grep -q "lookup 3997" || { R=1; /system/bin/ip route add local default dev lo table 3977; /system/bin/ip rule add pref 2989 fwmark $MK/$MK lookup 3977; }
$I -N VTHEV_I; $I -N VTHEV_O; for x in 21000:21999=18188 22000:22999=18288; do
$I -A VTHEV_I -i lo -p tcp --sport ${x%=*} -m mark --mark $MK/$MK -j TPROXY --on-ip 127.0.0.1 --on-port ${x#*=} --tproxy-mark $MK/$MK || echo нет TPROXY
$I -A VTHEV_O -o lo -p tcp --dport ${x%=*} -j MARK --set-xmark 0/$MK; $I -A VTHEV_O -p tcp --sport ${x%=*} -m owner --gid-owner $G -j MARK --set-xmark $MK/$MK; done
$I -I PREROUTING -j VTHEV_I; $I -I OUTPUT -j VTHEV_O; sleep 1
c() { b=$1; shift; $VG $G -c "$C -s --local-port $b $*"; }; A=21000-21999; B=22000-22999; W=198.18.0.1
nm() { [ $1 = $A ] && echo старый || echo "новый "; }
sm() { grep -E '^(Rss|Pss_Anon|Swap):' /proc/$1/smaps_rollup 2>/dev/null | tr -s ' ' | cut -d' ' -f1,2 | tr '\n' ' ' || grep VmRSS /proc/$1/status; }
mem() { echo "$1: старый $(sm $P1), новый $(sm $P2)КБ, fd $(ls /proc/$P1/fd | wc -l)/$(ls /proc/$P2/fd | wc -l), cpu $(cut -d' ' -f14,15 /proc/$P1/stat)/$(cut -d' ' -f14,15 /proc/$P2/stat)"; }
ord() { [ $(($1 % 2)) = 1 ] && echo "$B $A" || echo "$A $B"; }
mem "старт"
if [ $2 = loc ]; then
 H=$(c $A http://$W/sha); [ ${#H} = 64 ] || { echo "SOCKS на ПК не отвечает"; exit 1; }; head -c 3000000 $O$O /dev/urandom > up 2>/dev/null; U=$(sha256sum up | cut -c1-64)
 for k in 1 2 3 4 5 6; do for s in $(ord $k); do r=$(c $s "-o big.$s -w '%{speed_download} %{http_code}' http://$W/big"); h=$(sha256sum big.$s | cut -c1-64); u=$(c $s "--data-binary @up http://$W/up"); echo "$(nm $s) скачать 8 МБ: ${r%% *} Б/с $([ $h = $H ] && echo цел || echo БИТЫЙ), отправить $([ "$u" = $U ] && echo цел || echo БИТЫЙ)"; done; done
 for k in 1 2 3 4 5 6; do for s in $(ord $k); do u=; i=0; while [ $i -lt 100 ]; do i=$((i+1)); u="$u -o /dev/null http://$W/s$i"; done; c $s "-w '%{http_code} %{time_total}\n' $u" | sort -k2 -n > t; echo "$(nm $s) 100 мелких в одном соединении: 200 — $(grep -c ^200 t), медиана $(sed -n 50p t | cut -d' ' -f2), 95-й $(sed -n 95p t | cut -d' ' -f2) с"; done; done
 for s in $A $B; do echo "$(nm $s) отказ прокси: $(c $s "-o /dev/null -m 12 -w '%{exitcode} %{time_total}' http://$W:8443/")  прокси молчит: $(c $s "-o /dev/null -m 5 -w '%{exitcode} %{time_total}' http://$W:8080/")"; done; c $A "-o /dev/null -m 30 -w '%{exitcode} %{time_total}' http://$W:8080/" > q1 & c $B "-o /dev/null -m 30 -w '%{exitcode} %{time_total}' http://$W:8080/" > q2 & Q=$!
 for s in $A $B; do u=; i=0; while [ $i -lt $N ]; do i=$((i+1)); u="$u -o /dev/null http://$W/hang=20"; done; c $s "-Z --parallel-immediate --parallel-max $N -m 40 -w '%{http_code}\n' $u" > h.$s & eval J$([ $s = $A ] && echo 1 || echo 2)=$!; done
 sleep 6; mem "простой $N соединений, 6 с"; sleep 10; mem "простой, 16 с"; wait $J1 $J2; echo "ответили после простоя 20 с: старый $(grep -c ^200 h.$A)/$N, новый $(grep -c ^200 h.$B)/$N"; sleep 2; mem "после"; wait $Q; echo "прокси молчит на CONNECT, до 30 с: старый $(cat q1), новый $(cat q2)"
else
 for k in 1 2 3 4 5; do for s in $(ord $k); do echo "$(nm $s) $(c $s "-o tr -m 15 -w '%{http_code} TLS %{time_appconnect} всего %{time_total}' https://www.cloudflare.com/cdn-cgi/trace") $(grep loc= tr); 5 МБ: $(c $s "-o /dev/null -m 20 -w '%{http_code} %{speed_download} Б/с' 'https://speed.cloudflare.com/__down?bytes=5000000'")"; done; done; mem "после"
fi
kill -0 $P1 && kill -0 $P2 && echo "оба живы"; echo "журналы:"; cat log.18188 out.18188 | tail -n 3; echo --; cat log.18288 out.18288 | tail -n 3
