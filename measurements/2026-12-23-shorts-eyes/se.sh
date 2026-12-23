#!/system/bin/sh
# Шортсы глазами: листает и пишет экран (уменьшенный), пакеты TCP/UDP 443 (120 Б на кадр), соединения YouTube раз в секунду, журнал модуля.
# sh se.sh ЛИСТАНИЙ ШАГ_С [БЫСТРЫХ [ПАУЗА_С]] — перед каждым листанием БЫСТРЫХ рывков по ~0,7 с; ПАУЗА — домой посередине. Всё в /data/local/tmp/vtse; экран и пакеты в репозиторий не класть
D=/data/local/tmp/vtse; L=/data/local/tmp/vpn_tether.log; N=${1:-28}; ST=${2:-6}; B=${3:-0}; PA=${4:-0}; rm -rf /data/local/tmp/vtse; mkdir -p $D; chmod 777 $D
W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1); LB=$(wc -l < $L)
tcpdump -i $W -n -s 120 -U -w $D/c.pcap "port 443" 2>/dev/null & TP=$!
( while :; do t=$(date +%s.%N | cut -c1-14); ss -tnHi 2>/dev/null | wc -l >/dev/null; ss -tnpH 2>/dev/null | grep -F youtube | awk -v t=$t '{print t, $1, $2, $3, $4, $5}'; sleep 1; done ) > $D/ss.txt & SP=$!
trap 'kill $TP $SP $RP 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
# 23.12 VIEW поднял задачу YouTube, а сверху в ней лежала страница настроек — стенд листал настройки. Свайп — только если окно YouTube
yt() { dumpsys window 2>/dev/null | grep mCurrentFocus | grep -q 'com.google.android.youtube/'; }
sw() { yt || { echo "STOP $(date +%s.%N) на экране не YouTube" | tee -a $D/marks; exit 1; }; input swipe 608 1900 608 600 $1; }
am start -a android.intent.action.VIEW -d https://www.youtube.com/shorts com.google.android.youtube >/dev/null 2>&1; sleep 5; yt || { echo "на экране не YouTube"; exit 1; }
screenrecord --size 304x660 --bit-rate 1500000 --time-limit $((N * ST + N * B * 9 / 10 + PA + 6)) $D/s.mp4 & RP=$!; date +%s.%N | sed 's/^/REC /' > $D/marks; sleep 1.5
i=0; while [ $i -lt $N ]; do i=$((i+1))
 [ $PA -gt 0 ] && [ $i = $((N / 2 + 1)) ] && { echo "P $(date +%s.%N)" >> $D/marks; input keyevent 3; sleep $PA; am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n com.google.android.youtube/.app.honeycomb.Shell\$HomeActivity >/dev/null 2>&1; sleep 1; }
 b=0; while [ $b -lt $B ]; do b=$((b+1)); sw 90; sleep 0.55; done; sw 160; echo "S $(date +%s.%N) $i" >> $D/marks; sleep $((ST - 1)).7; done
wait $RP; tail -n +$((LB + 1)) $L > $D/log.txt; date +%s.%N | sed 's/^/END /' >> $D/marks; ls -l $D
