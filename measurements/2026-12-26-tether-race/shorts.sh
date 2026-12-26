#!/system/bin/sh
# Шортсы на клиенте раздачи без рута (adb shell): запись экрана и метки листаний для ../2026-12-23-shorts-eyes/see.py.
# shorts.sh ЛИСТАНИЙ ШАГ_С — всё в /data/local/tmp/vtse; листает, только пока на экране YouTube. Запись наружу не класть
D=/data/local/tmp/vtse; N=$1; ST=$2; rm -rf /data/local/tmp/vtse; mkdir -p $D
SW=$(wm size | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1); SW=$(echo $SW | awk '{ x = int($1 * 0.44); print x, int($2 * 0.69), x, int($2 * 0.21) }')
yt() { dumpsys window 2>/dev/null | grep mCurrentFocus | grep -q 'com.google.android.youtube/'; }
am start -a android.intent.action.VIEW -d https://www.youtube.com/shorts -p com.google.android.youtube >/dev/null 2>&1; sleep 5; yt || { echo "на экране не YouTube"; exit 1; }
logcat -T 1 -v epoch > $D/logcat.txt 2>/dev/null & LP=$!
screenrecord --size 304x676 --bit-rate 1500000 --time-limit $((N * ST + 8)) $D/s.mp4 & RP=$!; trap 'kill $LP $RP 2>/dev/null' EXIT
date +%s.%N | sed 's/^/REC /' > $D/marks; sleep 1.5
i=0; while [ $i -lt $N ]; do i=$((i+1)); yt || { echo "STOP $i: на экране не YouTube"; break; }; input swipe $SW 160; echo "S $(date +%s.%N) $i" >> $D/marks; sleep $((ST - 1)).7; done
[ $i = $N ] || kill -2 $RP; wait $RP; echo готово
