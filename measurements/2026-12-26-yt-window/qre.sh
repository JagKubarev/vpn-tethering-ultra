#!/system/bin/sh
# qab.sh "1 0 0 1" ЛИСТАНИЙ ШАГ_С — шортсы на самом телефоне r — гонка TCP, e — окно на каждом запросе до 32 КБ; d — двойное малое окно (YT_RACE=0; vt_wssize_ramp с req у всех стоек), гонка QUIC выключена, YouTube каждый раз заново; только logcat и журнал модуля.
# Листает, только пока на экране YouTube; батарея меньше 1 % — стоп. В конце YT_QRACE как было. Всё в /data/local/tmp/qab/N-X/
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/qab; n=0;  L=/data/local/tmp/vpn_tether
yt() { dumpsys window 2>/dev/null | grep mCurrentFocus | grep -q 'com.google.android.youtube/'; }
sets() { sh $M/webctl.sh set YT_RACE $1 >/dev/null; sh $M/webctl.sh set YT_QRACE $2 >/dev/null; sh $M/webctl.sh apply >/dev/null; }
setq() { case $1 in r) sets 1 0 ;; [de]) sets 0 0 ;; esac; }
X=$M/zapret2/lua/vpn-tether.lua; nf() { kill $(cat /data/local/tmp/vpn_tether_nfqws.pid); i=0; while [ $i -lt 40 ]; do sleep 1; i=$((i+1)); [ "$(ps -A -o ARGS | grep -c '[q]num=200 ')" = 1 ] && [ $i -ge 3 ] && return 0; done; return 1; }
grep -E '^YT_(RACE|QRACE)=' /data/adb/vpn_tether.conf
cp -p $X /data/local/tmp/vpn-tether.lua.orig; cat /data/local/tmp/mssb/every.lua > $X; grep -c 'на КАЖДОМ' $X; nf && echo "nfqws2 с двойным окном" || { cp -p /data/local/tmp/vpn-tether.lua.orig $X; echo "nfqws2 не встал"; exit 1; }
LP=""; fin() { [ -n "$LP" ] && kill $LP 2>/dev/null; sets 1 1; cp -p /data/local/tmp/vpn-tether.lua.orig $X; nf; echo "конец $(md5sum $X | cut -c1-6)"; }
trap fin EXIT; trap 'exit 1' INT TERM; trap '' HUP
SW=$(wm size | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1); SW=$(echo $SW | awk '{ x = int($1 * 0.44); print x, int($2 * 0.69), x, int($2 * 0.21) }')
for q in $1; do
 n=$((n+1)); b=$(cat /sys/class/power_supply/battery/capacity); [ $b -lt 1 ] && { echo "батарея $b % — стоп"; break; }
 R=$D/$n-$q; mkdir -p $R; setq $q; i=0; while [ $i -lt 25 ]; do sleep 1; i=$((i+1)); s="$(sed -n 's/^yt_race=//p' $M/status)/$(sed -n 's/^yt_qrace=//p' $M/status)"; [ $i -ge 4 ] && case $q$s in ron/|ron/off|[de]/|[de]off/off|[de]off/) break ;; esac; done
 am force-stop com.google.android.youtube; sleep 1; t0=$(date +%s)
 am start -a android.intent.action.VIEW -d https://www.youtube.com/shorts -p com.google.android.youtube >/dev/null 2>&1; sleep 6; yt || { echo "на экране не YouTube — стоп"; break; }
 logcat -T 1 -v epoch -s YT.mlplayer:V YT.onesie:V YT.qoe:V YT.player:V > $R/logcat.txt 2>/dev/null & LP=$!
 i=0; while [ $i -lt $2 ]; do i=$((i+1)); yt || { echo "ушли с YouTube"; break 2; }; input swipe $SW 160; echo "S $(date +%s.%N) $i" >> $R/marks; sleep $3; done
 kill $LP; LP=""; awk -v t=$t0 '$1 >= t' ${L}_ytqrace.log > $R/qrace; awk -v t=$t0 '$1 >= t' ${L}_ytrace.log > $R/race; tail -n 60 $L.log | grep YouTube > $R/log
 echo "$(date +%T) прогон $n, $q, состояние [$s], батарея $b %"
done
