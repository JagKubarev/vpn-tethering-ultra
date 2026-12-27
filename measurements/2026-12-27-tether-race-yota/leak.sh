#!/bin/bash
# leak.sh ПАПКА СЕКУНД "СЕК:действие …" — с компьютера: lk.sh на раздающем, lc.sh и шортсы на клиенте, действия по времени (tap — кнопка Incy, если он на экране; иначе команда root)
export MSYS_NO_PATHCONV=1; R=$1; mkdir -p $R; IP="173.194.151.65 74.125.111.115 173.194.164.210 74.125.110.135 74.125.111.130"
$ADB -s $RT exec-out "su -c 'sh /data/local/tmp/lk.sh $2 </dev/null 2>&1'" > $R/lk.log & $ADB -s $CL shell "sh /data/local/tmp/lc.sh $(($2-5)) $IP" >/dev/null &
$ADB -s $CL shell "sh /data/local/tmp/cl.sh $((($2-12)/4)) 3.4" > $R/cl.log 2>&1 &
s=$(date +%s); : > $R/act; for x in $3; do t=${x%%:*}; a=${x#*:}; a=${a//_/ }; while [ $(($(date +%s)-s)) -lt $t ]; do sleep 0.1; done
 if [ "$a" = tap ]; then $ADB -s $RT shell 'dumpsys window | grep mCurrentFocus | grep -q llc.itdev.incy/ && { echo "$(date +%s.%N) tap"; input tap 608 765; } || echo "на экране не Incy"' >> $R/act
 else $ADB -s $RT exec-out "su -c 'echo \"\$(date +%s.%N) $a\"; $a </dev/null >/dev/null 2>&1; echo \"\$(date +%s.%N) готово\"'" >> $R/act; fi; done; wait
for f in pcap.txt ss st err; do $ADB -s $RT exec-out "su -c 'cat /data/local/tmp/lk/$f'" > $R/$f & done; $ADB -s $CL exec-out "cat /data/local/tmp/lc.out" > $R/lc.out; $ADB -s $RT exec-out "su -c 'tail -n 60 /data/local/tmp/vpn_tether.log'" > $R/log; wait
