#!/system/bin/sh
# wq.sh "e r r e e r" ЛИСТАНИЙ ШАГ_С — e: малое окно на каждом запросе (YT_RACE=0), r: гонка TCP (YT_RACE=1); гонка QUIC в обоих. YouTube каждый раз заново.
# Листает, только пока на экране YouTube. В конце YT_RACE как был. Всё в /data/local/tmp/wq/N-X/
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/wq; n=0; L=/data/local/tmp/vpn_tether; rm -rf /data/local/tmp/wq; mkdir -p $D
R0=$(sed -n 's/^YT_RACE=//p' /data/adb/vpn_tether.conf); W=$(sed -n 's/^wan=//p' $M/status)
yt() { dumpsys window 2>/dev/null | grep mCurrentFocus | grep -q 'com.google.android.youtube/'; }
setrace() { sh $M/webctl.sh set YT_RACE $1 >/dev/null; sh $M/webctl.sh apply >/dev/null; }
LP=""; fin() { [ -n "$LP" ] && kill $LP 2>/dev/null; setrace ${R0:-0}; echo "конец, YT_RACE=$(sed -n 's/^YT_RACE=//p' /data/adb/vpn_tether.conf)"; }
trap fin EXIT; trap 'exit 1' INT TERM; trap '' HUP
SW=$(wm size | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1); SW=$(echo $SW | awk '{ x = int($1 * 0.44); print x, int($2 * 0.69), x, int($2 * 0.21) }')
for q in $1; do
 n=$((n+1)); b=$(cat /sys/class/power_supply/battery/capacity); [ $b -lt 2 ] && { echo "батарея $b % — стоп"; break; }
 R=$D/$n-$q; mkdir -p $R; [ $q = r ] && w=1 || w=0; setrace $w
 i=0; while [ $i -lt 25 ]; do sleep 1; i=$((i+1)); s="$(sed -n 's/^yt_race=//p' $M/status)/$(sed -n 's/^yt_qrace=//p' $M/status)"; [ $i -ge 4 ] && case $q$s in ron/on|e/on|eoff/on) break ;; esac; done
 am force-stop com.google.android.youtube; sleep 1; t0=$(date +%s)
 tcpdump -i $W -s 160 -w $R/p.pcap "port 443" >/dev/null 2>&1 & LP=$!
 logcat -T 1 -v epoch -s YT.mlplayer:V YT.onesie:V YT.qoe:V > $R/logcat.txt 2>/dev/null & LP="$LP $!"
 am start -a android.intent.action.VIEW -d https://www.youtube.com/shorts -p com.google.android.youtube >/dev/null 2>&1; sleep 6; yt || { echo "на экране не YouTube — стоп"; break; }
 i=0; while [ $i -lt $2 ]; do i=$((i+1)); yt || { echo "ушли с YouTube"; break 2; }; input swipe $SW 160; echo "S $(date +%s.%N) $i" >> $R/marks; sleep $3; done
 kill $LP; LP=""; awk -v t=$t0 '$1 >= t' ${L}_ytqrace.log > $R/qrace; awk -v t=$t0 '$1 >= t' ${L}_ytrace.log > $R/race; tail -n 60 $L.log | grep YouTube > $R/log
 echo "$(date +%T) прогон $n, $q, гонки TCP/QUIC [$s], батарея $b %"
done; chmod -R a+rX $D
