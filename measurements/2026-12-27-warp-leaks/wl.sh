#!/bin/bash
# wl.sh ПАПКА СЕКУНД "СЕК:действие …" — с компьютера (ADB, RT, CL в окружении): wk.sh на раздающем, wc.sh на клиенте, действия по времени: команда root (_ вместо пробела) или tap — кнопка Incy, если он на экране
export MSYS_NO_PATHCONV=1; R=$1; mkdir -p $R
$ADB -s $RT exec-out "su -c 'sh /data/local/tmp/wk.sh $2 </dev/null 2>&1'" > $R/wk.log & $ADB -s $CL shell "sh /data/local/tmp/wc.sh $(($2-5))" >/dev/null &
s=$(date +%s); : > $R/act; for x in $3; do t=${x%%:*}; a=${x#*:}; a=${a//_/ }; while [ $(($(date +%s)-s)) -lt $t ]; do sleep 0.1; done
 if [ "$a" = tap ]; then $ADB -s $RT shell 'dumpsys window | grep mCurrentFocus | grep -q llc.itdev.incy/ && { echo "$(date +%s.%N) tap"; input tap 608 765; } || echo "0 на экране не Incy"' >> $R/act
 else $ADB -s $RT exec-out "su -c 'echo \"\$(date +%s.%N) $a\"; $a </dev/null >/dev/null 2>&1'" >> $R/act; fi; done; wait
for f in pcap.txt st ph err; do $ADB -s $RT exec-out "su -c 'cat /data/local/tmp/wk/$f'" > $R/$f & done; $ADB -s $CL exec-out "cat /data/local/tmp/wc.out" > $R/wc.out; $ADB -s $RT exec-out "su -c 'tail -n 80 /data/local/tmp/vpn_tether.log'" > $R/log; wait
