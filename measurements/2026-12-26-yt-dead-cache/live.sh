# live.sh QRACE ССЫЛКА СЕК [листаний] — YouTube заново, захват и logcat в /data/local/tmp/lv/
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/lv; mkdir -p $D; rm -f $D/*
yt() { dumpsys window 2>/dev/null | grep mCurrentFocus | grep -q 'com.google.android.youtube/'; }
am force-stop com.google.android.youtube; sleep 1; date +%s > $D/t0
tcpdump -i wlan0 -s 160 -w $D/p.pcap "port 443" >/dev/null 2>&1 & P=$!
logcat -T 1 -v epoch -s YT.mlplayer:V YT.onesie:V YT.qoe:V YT.player:V > $D/logcat.txt 2>/dev/null & L=$!
am start -a android.intent.action.VIEW -d "$2" -p com.google.android.youtube >/dev/null 2>&1; sleep 6; i=0; e=$(($(date +%s)+$3))
SW=$(wm size | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1); SW=$(echo $SW | awk '{ x = int($1 * 0.44); print x, int($2 * 0.69), x, int($2 * 0.21) }')
while [ $(date +%s) -lt $e ]; do yt || { echo "ушли с YouTube"; break; }; if [ $i -lt ${4:-0} ]; then i=$((i+1)); input swipe $SW 160; echo "S $(date +%s.%N) $i" >> $D/marks; sleep 4; else sleep 2; fi; done
screencap -p $D/s.png; kill $P $L; tail -n 40 /data/local/tmp/vpn_tether.log | grep -E "YouTube|ядр" > $D/log; chmod 644 $D/*
