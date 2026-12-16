#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n mc.sh || exit 1
TG="www.facebook.com@31.13.72.36 www.facebook.com@157.240.205.35 www.instagram.com@57.144.74.34 i.instagram.com@31.13.72.53 x.com@172.66.0.227" DUR=14400 STEP=60 setsid nohup sh /data/local/tmp/dq1/mc.sh > /data/local/tmp/dq1/mc.err 2>&1 < /dev/null &
echo started
