#!/system/bin/sh
# Живой Instagram: N перезапусков подряд, полная запись UDP 443 и ICMP на мобильной сети. sh igq.sh N СЕК
D=/data/local/tmp/igq; rm -rf $D; mkdir -p $D; tcpdump -i rmnet_data1 -s 0 -w $D/q.pcap 'udp port 443 or icmp' >/dev/null 2>&1 & TP=$!; sleep 0.7; k=0
while [ $k -lt $1 ]; do am force-stop com.instagram.android; sleep 1; monkey -p com.instagram.android -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1; sleep $2; k=$((k+1)); done
[ -n "$3" ] && sh /data/local/tmp/q1.sh $3
kill -INT $TP; sleep 0.5; chmod 755 $D; chmod 644 $D/*
