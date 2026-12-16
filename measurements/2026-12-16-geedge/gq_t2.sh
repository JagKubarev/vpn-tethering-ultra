#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
cd /data/local/tmp/dq1 || exit 1
sh -n gq.sh || exit 1
NORENEW=1 PH="q" DUR=40 STEP=5 QK=2 QW=30 O=/data/local/tmp/dq1/gq1.txt sh /data/local/tmp/dq1/gq.sh &
sleep 14
X="-o $(grep ^wan= /data/adb/modules/vpn-to-hotspot-usb/status | cut -d= -f2) -m connmark --mark 0x08000000/0x08000000 -p tcp --dport 9 -j RETURN"
iptables -w 2 -t mangle -I POSTROUTING 1 $X
sleep 12
iptables -w 2 -t mangle -S POSTROUTING | sed -n 2,4p | cut -c1-110
iptables -w 2 -t mangle -D POSTROUTING $X
wait
cat /data/local/tmp/dq1/gq1.txt | grep -v "^G:"
iptables -t mangle -S | grep -cE "0x0[89]|0x098"
