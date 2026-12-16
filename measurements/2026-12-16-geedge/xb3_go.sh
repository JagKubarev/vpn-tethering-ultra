#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n xb.sh || exit 1
N=3 VARS="full d20 d20n fn20" O=/data/local/tmp/dq1/xb3.txt SITES="www.facebook.com www.instagram.com x.com rutracker.org" sh /data/local/tmp/dq1/xb.sh
