#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n gq.sh || exit 1
PH="g q v" DUR=3000 STEP=10 QK=3 QW=600 setsid nohup sh /data/local/tmp/dq1/gq.sh > /data/local/tmp/dq1/gq.err 2>&1 < /dev/null &
echo started
