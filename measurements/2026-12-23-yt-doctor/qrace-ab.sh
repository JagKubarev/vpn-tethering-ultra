# с компьютера: bash qrace-ab.sh — шортсы (jerk) с гонкой QUIC (vtq, проба) и без неё, порядок on off off on off on on off. В конце гонка включена
V=/data/local/tmp/vtq/vtq.sh; T="$(cygpath -m "$TEMP")/yd"
on() { adb shell "su -c 'sh $V stop; setsid sh $V watch </dev/null >>/data/local/tmp/vtq/watch.log 2>&1 & sleep 6; sh $V status | sed -n 2,3p'"; }
off() { adb shell "su -c 'sh $V stop; sleep 3; sh $V status | sed -n 2,3p'"; }
trap on EXIT; n=0
for m in ${ORDER:-on off off on off on on off}; do n=$((n+1)); r=qr$n-$m
 while :; do M=$(adb shell date +%M | tr -d '\r'); case "$M" in 26|27|28|46|47|48|06|07|08) sleep 5 ;; *) break ;; esac; done     # замер стоек по часам
 echo "##### $r $(adb shell date +%T)"; $m; adb shell cmd statusbar collapse
 bash yd-run.sh $r jerk full fresh 2>&1 | grep -E 'связь|видео  |API|плеер|экран|быстрых|разрывы|не дошёл' | cut -c1-150
done
