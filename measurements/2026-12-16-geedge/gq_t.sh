#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n gq.sh || exit 1
NORENEW=1 PH="q" DUR=50 STEP=5 QK=2 QW=30 O=/data/local/tmp/dq1/gq0.txt sh /data/local/tmp/dq1/gq.sh
cat /data/local/tmp/dq1/gq0.txt
