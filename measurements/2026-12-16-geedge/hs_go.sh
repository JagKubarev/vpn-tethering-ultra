#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n hs.sh || exit 1
N=3 O=/data/local/tmp/dq1/hs.txt setsid nohup sh /data/local/tmp/dq1/hs.sh > /data/local/tmp/dq1/hs.err 2>&1 < /dev/null &
echo started
