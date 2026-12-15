#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n dl.sh || exit 1
grep -q "^ *209 " /proc/net/netfilter/nfnetlink_queue && exit 1
setsid nohup sh /data/local/tmp/dq1/dl.sh > /data/local/tmp/dq1/dl.err 2>&1 < /dev/null &
echo started
