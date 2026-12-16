#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n ml.sh || exit 1
DUR=16 O=/data/local/tmp/dq1/ml0.txt sh /data/local/tmp/dq1/ml.sh
cat /data/local/tmp/dq1/ml0.txt
iptables -t mangle -S | grep -c 0x01000000; iptables -t nat -S OUTPUT | grep -c 3984
