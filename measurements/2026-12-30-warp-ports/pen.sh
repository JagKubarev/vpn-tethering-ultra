# pen.sh — вызвать штраф Cloudflare пачкой (как 28.12) и сразу проверить порты WARP напрямую; контроль — 1701. Нужны scan.py, ap.bin (apteka.ru), ya.bin, hosts.txt
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; P=/data/data/com.termux/files/usr/bin/python3; C=/data/adb/vpn_tether_warp; cd /data/local/tmp/un/wp
W=$(sed -n 's/^wan=//p' $M/status); MQ=443,500,1701,4443,4500,8095,8443
K1=500,854,859,864,878,880,890,891,894,903,908,928,934,939,942,943,945,946; K2=955,968,987,988,1002,1010,1014,1018,1070,1074,1180,1387,1701,1843,2371,2408,2506,3138; K3=3476,3581,3854,4177,4198,4233,4500,5279,5956,7103,7152,7156,7281,7559,8319,8742,8854,8886
scn() { $V 3998 -c "TRY=3 $P scan4.py $*" 2>&1; }
gauge() { scn q $W 162.159.198.2 443,8443,1701 10 2 ap.bin | tail -n 1; }
burst() { n=0; while read h; do n=$((n+1)); g=3999; [ $((n % 4)) = 0 ] && g=3998
  $V $g -c "curl -s -k -m 2 --resolve $h:443:104.$((16+RANDOM%4)).$((RANDOM%250)).$((1+RANDOM%250)) -o /dev/null https://$h/" </dev/null & [ $((n % 40)) = 0 ] && wait; done < hosts.txt; wait; }
ports() { scn q $W 162.159.198.2 $MQ 12 8 ap.bin > b1 & scn q $W 162.159.199.2 $MQ 12 8 ap.bin > b2 & scn d $W 162.159.195.1 $K1 1 10 $C/warp-2.conf > b3 & scn d $W 162.159.192.1 $K2 1 10 $C/warp-3.conf > b4 & scn d $W 188.114.97.1 $K3 1 10 $C/warp-4.conf > b5 & wait; cat b1 b2 b3 b4 b5; }
echo "## до: $(gauge)"; k=0
while [ $k -lt ${N:-4} ]; do k=$((k+1)); burst; x=$(gauge); echo "## $(date +%T) пачка $k: $x"; case "$x" in 443*) ;; *) break ;; esac; done
echo "## $(date +%T) порты"; ports; echo "## $(date +%T) после: $(gauge)"; grep -E '^(warp|warp_mq_via|opera)=' $M/status | tr '\n' ' '
