# run.sh СПИСОК ЦЕЛИ ИТОГ КРУГОВ — dd.sh с дампом портов стенда (150 Б на пакет)
cd /data/local/tmp/un || exit 1; rm -f $3 $3.pcap
W=$(sed -n 's/^wan=//p' /data/adb/modules/vpn-to-hotspot-usb/status)
sh fr.sh on >/dev/null 2>&1
tcpdump -i $W -s 150 -w $3.pcap "tcp portrange 41000-44999 or ((host 77.111.247.19 or host 77.111.247.25) and ip[6:2] & 0x3fff != 0)" >/dev/null 2>&1 & t=$!
sleep 1; TM=${TM:-5} sh dd.sh $1 $2 $3 $4; kill $t; sh fr.sh off >/dev/null 2>&1; chmod 644 $3 $3.pcap
