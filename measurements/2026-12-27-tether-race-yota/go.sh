#!/bin/bash
# go.sh "0 1 1 0" ЛИСТАНИЙ ШАГ_С ПАПКА ПЕРВЫЙ_НОМЕР — с компьютера; ADB, RT (раздающий), CL (клиент) в окружении. Гонки раздаче: 0 — нет, 1 — TCP и QUIC. YT_RACE всё время 1; прежнее вернуть rt.sh
export MSYS_NO_PATHCONV=1; n=$5
for q in $1; do R=$4/$n-$q; mkdir -p $R
 t=$($ADB -s $RT exec-out "su -c 'sh /data/local/tmp/rt.sh set 1 $q </dev/null'" | tr -d '\r'); T=$(echo "$t" | sed -n 's/^T \([0-9]*\).*/\1/p')
 o=$($ADB -s $CL shell "sh /data/local/tmp/cl.sh $2 $3 </dev/null" | tr -d '\r')
 $ADB -s $RT exec-out "su -c 'sh /data/local/tmp/rt.sh get $T </dev/null'" | tr -d '\r' > $R/raw
 for f in logcat.txt marks; do $ADB -s $CL exec-out "cat /data/local/tmp/tr/$f" > $R/$f; done
 awk -v d=$R '/^#/ { f = d "/" substr($0, 2); printf "" > f; next } { print > f }' $R/raw; mv $R/ytqrace $R/qrace; mv $R/ytrace $R/race
 echo "$(date +%T) $n-$q: $t $o"; case "$o" in *стоп*|*ушли*) break ;; esac; n=$((n+1)); done
