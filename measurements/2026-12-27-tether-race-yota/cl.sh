#!/system/bin/sh
# cl.sh ЛИСТАНИЙ ШАГ_С — на клиенте раздачи без рута: YouTube заново, шортсы, logcat плеера и метки листаний в /data/local/tmp/tr. Листает, только пока на экране YouTube
R=/data/local/tmp/tr; rm -rf /data/local/tmp/tr; mkdir -p $R
yt() { dumpsys window 2>/dev/null | grep mCurrentFocus | grep -q 'com.google.android.youtube/'; }
SW=$(wm size | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1); SW=$(echo $SW | awk '{ x = int($1 * 0.44); print x, int($2 * 0.69), x, int($2 * 0.21) }')
am force-stop com.google.android.youtube; sleep 1
am start -a android.intent.action.VIEW -d https://www.youtube.com/shorts -p com.google.android.youtube >/dev/null 2>&1; sleep 6; yt || { echo "на экране не YouTube — стоп"; exit 1; }
logcat -T 1 -v epoch -s YT.mlplayer:V YT.onesie:V YT.qoe:V YT.player:V > $R/logcat.txt 2>/dev/null & LP=$!; trap 'kill $LP 2>/dev/null' EXIT
i=0; while [ $i -lt $1 ]; do i=$((i+1)); yt || { echo "ушли с YouTube на $i"; break; }; input swipe $SW 160; echo "S $(date +%s.%N) $i" >> $R/marks; sleep $2; done
