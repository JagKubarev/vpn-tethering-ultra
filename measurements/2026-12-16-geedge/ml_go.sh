#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n ml.sh || exit 1
ps -A -o ARGS | grep -q "[m]l.sh" && { echo "уже идёт"; exit 1; }
DUR=43200 setsid nohup sh /data/local/tmp/dq1/ml.sh > /data/local/tmp/dq1/ml.err 2>&1 < /dev/null &
echo started
