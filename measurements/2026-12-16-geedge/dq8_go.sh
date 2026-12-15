#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n dq8.sh || exit 1
N=3 VARS="z d2 fd2 af2 fdd ffdd" SITES="www.cloudflare.com www.wikipedia.org ya.ru rutracker.org discord.com" setsid nohup sh /data/local/tmp/dq1/dq8.sh > /data/local/tmp/dq1/dq8.err 2>&1 < /dev/null &
echo started
