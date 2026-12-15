#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
N=2 DL="30 60 120" TG="www.facebook.com ya.ru" O=/data/local/tmp/dq1/dl2.txt setsid nohup sh /data/local/tmp/dq1/dl.sh > /data/local/tmp/dq1/dl2.err 2>&1 < /dev/null &
echo started
