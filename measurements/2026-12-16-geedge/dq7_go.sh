#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
N=3 VARS="z n2 n10" SITES="www.cloudflare.com www.wikipedia.org ya.ru" W=warp1 O=/data/local/tmp/dq1/dq7.txt setsid nohup sh /data/local/tmp/dq1/dq6.sh > /data/local/tmp/dq1/dq7.err 2>&1 < /dev/null &
echo started
