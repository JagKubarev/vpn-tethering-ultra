#!/bin/bash
# go3.sh — как go.sh, режимы: 0 — малое окно без гонок, 1 — гонки TCP и QUIC, 2 — малое окно и гонка QUIC (YT_RACE=0, YT_RACE_TETHER=1)
export MSYS_NO_PATHCONV=1; n=$5
for q in $1; do case $q in 0) A="0 0" ;; 1) A="1 1" ;; *) A="0 1" ;; esac; R=$4/$n-$q; mkdir -p $R
 t=$($ADB -s $RT exec-out "su -c 'sh /data/local/tmp/rt.sh set $A </dev/null'" | tr -d '\r'); T=$(echo "$t" | sed -n 's/^T \([0-9]*\).*/\1/p')
 o=$($ADB -s $CL shell "sh /data/local/tmp/cl.sh $2 $3 </dev/null" | tr -d '\r')
 $ADB -s $RT exec-out "su -c 'sh /data/local/tmp/rt.sh get $T </dev/null'" | tr -d '\r' > $R/raw
 for f in logcat.txt marks; do $ADB -s $CL exec-out "cat /data/local/tmp/tr/$f" > $R/$f; done
 awk -v d=$R '/^#/ { f = d "/" substr($0, 2); printf "" > f; next } { print > f }' $R/raw; mv $R/ytqrace $R/qrace; mv $R/ytrace $R/race
 echo "$(date +%T) $n-$q: $t $o"; case "$o" in *стоп*|*ушли*) break ;; esac; n=$((n+1)); done
