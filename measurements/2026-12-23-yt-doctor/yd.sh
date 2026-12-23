#!/system/bin/sh
# YouTube под микроскопом на текущей сети: экран, пакеты, DNS, conntrack с метками, сокеты YouTube, журналы модуля и гонок, пинг.
# sh yd.sh calm | jerk | video | cold [bare]  (45–75 с). bare — контроль: только экран, пакеты и logcat, без опроса сокетов и conntrack. Всё в /data/local/tmp/vtyd; записи наружу и в репозиторий не класть (там экран и адреса)
# Свайпы — только если на экране YouTube (23.12 прежний стенд листал настройки). Модуль не меняет.
# один прогон за раз: при обрыве USB прошлый ещё идёт на телефоне (23.12 два наложились)
L=/data/local/tmp/vtyd.pid; o=$(cat $L 2>/dev/null); [ -n "$o" ] && grep -q vtyd.sh /proc/$o/cmdline 2>/dev/null && { echo "ещё идёт прошлый прогон ($o)"; exit 3; }; echo $$ > $L
D=/data/local/tmp/vtyd; LD=/data/local/tmp; M=/data/adb/modules/vpn-to-hotspot-usb; X=$1; BARE=$2; NO=$3; I='/system/bin/iptables -w 2'; rm -rf /data/local/tmp/vtyd; mkdir -p $D
W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1); [ "$NO" = warp ] && W=warp0; CT=$M/bin/conntrack-arm64; YU=$(stat -c %u /data/data/com.google.android.youtube)
case "$X" in calm) T=68 ;; jerk) T=74 ;; video) T=74 ;; cold) T=62 ;; *) exit 2 ;; esac
yt() { dumpsys window 2>/dev/null | grep mCurrentFocus | grep -q 'com.google.android.youtube/'; }
mk() { echo "$1 $(date +%s.%N) $2" >> $D/marks; }
sw() { yt || { mk STOP "на экране не YouTube"; exit 1; }; input swipe 608 1900 608 600 $1; }
for f in vpn_tether.log vpn_tether_ytrace.log vtq/race.log; do wc -l < $LD/$f > $D/n.${f##*/} 2>/dev/null; done
{ echo "режим $X"; date '+%F %T'; echo "интерфейс $W"; ip -4 addr show $W | sed -n 's/.*inet \([0-9.]*\).*/адрес \1/p'; grep -E '^(net_label|zapret2_strategy|yt_|warp|opera|quic|gprobe|mode)=' $M/status; } > $D/info
tcpdump -i $W -n -s 260 -U -w $D/c.pcap "port 443" 2>/dev/null & P="$!"
tcpdump -i lo -n -s 600 -U -w $D/d.pcap "udp port 5354 or udp port 53" 2>/dev/null & P="$P $!"
logcat -v epoch -T 1 > $D/log.txt 2>/dev/null & P="$P $!"
: > $D/ct.txt; : > $D/ss.txt; : > $D/ping.txt
if [ "$BARE" != bare ]; then
( while :; do t=$(date +%s); { $CT -L -p tcp --dport 443; $CT -L -p udp --dport 443; } 2>/dev/null | sed "s/^/$t /" | cut -c1-330; sleep 1; done ) > $D/ct.txt & P="$P $!"
( while :; do t=$(date +%s); { ss -tnpH; ss -unpH; } 2>/dev/null | grep -F youtube | awk -v t=$t '{print t, $1, $2, $3, $(NF-2), $(NF-1)}'; sleep 1; done ) > $D/ss.txt & P="$P $!"
( while :; do t=$(date +%s.%N | cut -c1-14); r=$(ping -c 1 -W 1 -I $W 77.88.8.8 2>/dev/null | sed -n 's/.*time=\([0-9.]*\).*/\1/p'); echo "$t ${r:-нет}"; sleep 1; done ) > $D/ping.txt & P="$P $!"
fi
( while :; do echo "$(date +%s) $(cut -d" " -f1,4 /proc/loadavg) $(head -n 1 /proc/stat)"; sleep 1; done ) > $D/cpu.txt & P="$P $!"
mp() { for m in $(echo "${NO#map:}" | tr , ' '); do for p in tcp udp; do $I -t nat $1 -d ${m%=*} -p $p --dport 443 -j DNAT --to-destination ${m#*=}; done; done; }
# dns:АДРЕС:САЙТ[,САЙТ] — именам rr1–rr8---САЙТ.googlevideo.com отдавать АДРЕС (второй dnsproxy поверх модульного, :5356). DNAT (map) не годится:
# dns:АДРЕС:onesie — только кэшу из ссылки быстрого запуска (startup_critical_data.pb): отказ сразу вместо 4 с тишины, видео с остальных.
# nfqws шлёт подделки уже на новый адрес, и conntrack отдаёт ответы чужой записи — YouTube их не видит
dn() { for p in udp tcp; do $I -t nat $1 -p $p --dport 53 -j REDIRECT --to-ports 5356; done; }
oh() { strings /data/data/com.google.android.youtube/files/startup_critical_data/shared/startup_critical_data.pb | grep -oE "rr[0-9]+---[a-z0-9-]+\.googlevideo\.com" | tail -n 1; }
dns_on() { a=${NO#dns:}; g=${a%%:*}; for z in $(echo "${a#*:}" | tr , ' '); do for n in 1 2 3 4 5 6 7 8; do echo "$g rr$n---$z.googlevideo.com"; done; done > $D/hosts
 [ "${a#*:}" = onesie ] && { sleep 1; echo "$g $(oh)" > $D/hosts; }; cat $D/hosts | head -2
 $M/bin/dnsproxy-arm64 -l 127.0.0.1 -p 5356 -u 127.0.0.1:5354 --hosts-file-enabled --hosts-files=$D/hosts -o $D/dnsp.log >/dev/null 2>&1 & DP=$!; sleep 1; kill -0 $DP || { echo "dnsproxy стенда не встал"; exit 1; }; dn "-I VPN_PHONE_DNS 1"; }
off() { case "$NO" in dns:*) dn "-D VPN_PHONE_DNS" 2>/dev/null; kill $DP 2>/dev/null; return ;; map:*) mp "-D OUTPUT" 2>/dev/null; return ;; warp*) ip rule del pref 2960 2>/dev/null; return ;; esac; [ -n "$NO" ] || return; $I -D OUTPUT -d $NO -p udp -j REJECT; $I -D OUTPUT -d $NO -p tcp -j REJECT --reject-with tcp-reset; } 2>/dev/null
trap 'off; rm -f $L; kill $P $RP 2>/dev/null; pkill -P $$ 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
# map:КЭШ=GOOGLE[,…] — на время прогона подменить адрес кэша адресом сервера Google (DNAT, TCP и QUIC);
# третий параметр — fresh (перезапустить YouTube, контроль к warp), warpstart (старт через WARP — не местный сервер быстрого запуска, дальше напрямую), warp (YouTube на время прогона через WARP: другие кэши; пакеты пишем с warp0) или адрес, в котором YouTube на время прогона отказано (проверка лекарства); снимается сам
case "$NO" in warp*) ip rule add pref 2960 uidrange $YU-$YU lookup 3996 || exit 1; am force-stop com.google.android.youtube ;; esac
[ "$NO" = fresh ] && { NO=""; am force-stop com.google.android.youtube; }
case "$NO" in dns:*) am force-stop com.google.android.youtube; dns_on ;; map:*) mp "-I OUTPUT"; am force-stop com.google.android.youtube ;; ""|warp*) ;; *) $I -I OUTPUT 1 -d $NO -p tcp -j REJECT --reject-with tcp-reset; $I -I OUTPUT 1 -d $NO -p udp -j REJECT ;; esac
rec() { screenrecord --size 304x660 --bit-rate 1200000 --time-limit $T $D/s.mp4 & RP=$!; mk REC; sleep 1; }
go() { am start -a android.intent.action.VIEW -d "$1" com.google.android.youtube >/dev/null 2>&1; }
case "$X" in
calm|jerk) go https://www.youtube.com/shorts; sleep 5; yt || { echo "на экране не YouTube"; exit 1; }; [ "$NO" = warpstart ] && { ip rule del pref 2960; mk DIRECT; sleep 6; }; rec
 i=0; if [ $X = calm ]; then while [ $i -lt 8 ]; do i=$((i+1)); sw 160; mk S $i; sleep 7.6; done
 else while [ $i -lt 8 ]; do i=$((i+1)); b=0; while [ $b -lt 5 ]; do b=$((b+1)); sw 90; sleep 0.4; done; sw 160; mk S $i; sleep 4.4; done; fi ;;
video) am start -n com.google.android.youtube/.app.honeycomb.Shell\$HomeActivity >/dev/null 2>&1; sleep 2; rec; i=0
 for v in aqz-KE-bpKQ LXb3EKWsInQ dQw4w9WgXcQ; do i=$((i+1)); go "https://www.youtube.com/watch?v=$v"; mk S $i; sleep 23.5; done ;;
cold) rec; i=0; while [ $i -lt 4 ]; do i=$((i+1)); am force-stop com.google.android.youtube; sleep 1; am start -n com.google.android.youtube/.app.honeycomb.Shell\$HomeActivity >/dev/null 2>&1; mk S $i; sleep 13; done ;;
esac
wait $RP; mk END "$(oh)"
for f in vpn_tether.log vpn_tether_ytrace.log vtq/race.log; do n=$(cat $D/n.${f##*/}); tail -n +$((n + 1)) $LD/$f > $D/${f##*/}; done
echo "$YU" > $D/uid; chmod -R a+rX $D; cat $D/marks | tail -1
