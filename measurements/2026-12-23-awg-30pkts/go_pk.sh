#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
setsid sh /data/local/tmp/pk30s.sh > /data/local/tmp/pk30.log 2>&1 < /dev/null &
