#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n dq6.sh || exit 1
N=3 VARS="z n2 n3 n4 n5 n7 n9 n10 fn10 fz10" SITES="www.cloudflare.com www.wikipedia.org ya.ru" setsid nohup sh /data/local/tmp/dq1/dq6.sh > /data/local/tmp/dq1/dq6.err 2>&1 < /dev/null &
echo started
