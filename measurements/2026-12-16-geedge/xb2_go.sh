#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n xb.sh || exit 1
N=4 VARS="z full fmd5 fseq" O=/data/local/tmp/dq1/xb2.txt SITES="www.facebook.com www.instagram.com rutracker.org discord.com x.com" sh /data/local/tmp/dq1/xb.sh
