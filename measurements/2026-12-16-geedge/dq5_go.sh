#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n dq5.sh || exit 1
S="www.cloudflare.com www.wikipedia.org ya.ru www.facebook.com rutracker.org"
( N=3 VARS="z n10 s10 n19" SITES="$S" W=rmnet_data1 O=/data/local/tmp/dq1/dq5r.txt sh /data/local/tmp/dq1/dq5.sh; N=3 VARS="z n10 s10 n19" SITES="$S" W=warp0 O=/data/local/tmp/dq1/dq5w.txt sh /data/local/tmp/dq1/dq5.sh ) > /data/local/tmp/dq1/dq5.err 2>&1 < /dev/null &
echo started
