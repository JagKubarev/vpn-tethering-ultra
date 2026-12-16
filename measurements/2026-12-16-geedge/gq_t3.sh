#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n gq.sh || exit 1
NORENEW=1 PH="q" DUR=25 STEP=5 QK=2 QW=30 O=/data/local/tmp/dq1/gq2.txt sh /data/local/tmp/dq1/gq.sh
grep -v "^G:" /data/local/tmp/dq1/gq2.txt
iptables -t mangle -S | grep -cE "0x098|0x090"; iptables -t nat -S OUTPUT | grep -c 398[45]
