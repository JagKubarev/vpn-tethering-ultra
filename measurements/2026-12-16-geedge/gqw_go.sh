#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n gqw.sh && sh -n gq.sh || exit 1
setsid nohup sh /data/local/tmp/dq1/gqw.sh > /data/local/tmp/dq1/gqw.err 2>&1 < /dev/null &
echo started
