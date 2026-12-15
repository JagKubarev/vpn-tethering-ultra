#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
grep -q "^ *209 " /proc/net/netfilter/nfnetlink_queue && exit 1
N=3 VARS="z full" SITES="www.cloudflare.com developers.cloudflare.com www.wikipedia.org ru.wikipedia.org rutracker.org discord.com ya.ru" O=/data/local/tmp/dq1/dq9.txt setsid nohup sh /data/local/tmp/dq1/dq8.sh > /data/local/tmp/dq1/dq9.err 2>&1 < /dev/null &
echo started
