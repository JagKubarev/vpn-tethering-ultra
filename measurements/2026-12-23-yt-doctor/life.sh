#!/system/bin/sh
# Сколько живёт ссылка быстрого запуска, полученная через WARP: старт YouTube через WARP → прямой путь → 30 роликов по 20 с →
# свернуть на минуту, 5 роликов → перезапуск напрямую, 5 роликов. ~13 мин. Экран не пишет. Свайпы — только при YouTube на экране.
L=/data/local/tmp/vtyd.pid; o=$(cat $L 2>/dev/null); [ -n "$o" ] && grep -q vtyd /proc/$o/cmdline 2>/dev/null && { echo "ещё идёт прогон ($o)"; exit 3; }; echo $$ > $L
D=/data/local/tmp/vtyd; rm -rf /data/local/tmp/vtyd; mkdir -p $D; Y=com.google.android.youtube; YU=$(stat -c %u /data/data/$Y)
W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1); [ -d /sys/class/net/warp0 ] || { echo "нет warp0"; exit 1; }
oh() { strings /data/data/$Y/files/startup_critical_data/shared/startup_critical_data.pb | grep -oE "rr[0-9]+---[a-z0-9-]+" | tail -n 1; }
mk() { echo "$1 $(date +%s.%N) $2 $(oh)" >> $D/marks; }
yt() { dumpsys window 2>/dev/null | grep mCurrentFocus | grep -q "$Y/"; }
trap 'ip rule del pref 2960 2>/dev/null; kill $P 2>/dev/null; rm -f $L' EXIT; trap 'exit 1' INT TERM HUP
tcpdump -i $W -n -s 60 -U -w $D/c.pcap "udp port 443" 2>/dev/null & P=$!
tcpdump -i lo -n -s 600 -U -w $D/d.pcap "udp port 5354" 2>/dev/null & P="$P $!"
logcat -v epoch -T 1 -s YT.onesie:V YT.mlplayer:V > $D/log.txt 2>/dev/null & P="$P $!"
go() { am start -a android.intent.action.VIEW -d https://www.youtube.com/shorts $Y >/dev/null 2>&1; sleep 6; }
sw() { n=0; while [ $n -lt $2 ]; do n=$((n+1)); yt || { mk STOP "не YouTube"; exit 1; }; input swipe 608 1900 608 600 90; sleep 0.4; input swipe 608 1900 608 600 90; sleep 0.4; input swipe 608 1900 608 600 160; mk $1 $n; sleep $3; done; }
am force-stop $Y; ip rule add pref 2960 uidrange $YU-$YU lookup 3996 || exit 1; mk WARP -; go; ip rule del pref 2960; mk DIRECT -; sleep 6
sw A 30 18; input keyevent 3; mk HOME -; sleep 60; am start -n $Y/.app.honeycomb.Shell\$HomeActivity >/dev/null 2>&1; sleep 3; go; sw B 5 8
am force-stop $Y; sleep 1; mk RESTART -; go; sw C 5 8; mk END -; chmod -R a+rX $D
