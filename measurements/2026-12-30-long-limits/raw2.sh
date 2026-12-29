# raw2.sh — сырые данные мимо обхода, с дампом и контролем (Яндекс, GitHub): нужны подтверждения и ответ
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; W=$(sed -n 's/^wan=//p' $M/status); cd /data/local/tmp/un
T="77.111.247.19 217.144.190.216 109.120.187.249 77.88.55.242 140.82.121.4"
tcpdump -i $W -s 150 -w raw.pcap "tcp and (host $(echo $T | sed 's/ / or host /g'))" >/dev/null 2>&1 & t=$!
sleep 1; n=45100
for h in $T; do for pk in 443:ssh 443:rnd200 443:rnd9000 443:http 80:http 80:rnd200 80:rnd9000 22:ssh; do p=${pk%%:*}; k=${pk#*:}; n=$((n+1))
 ( $V 3998 -c "(cat rw/$k; sleep 4) | timeout 6 nc -w 5 $h $p > rw/o.$n 2>&1" </dev/null; echo "$n $h $p $k $(stat -c %s rw/o.$n) $(head -c 12 rw/o.$n | xxd -p)" ) & sleep 0.05; done; done; sleep 9; kill $t; wait; chmod 644 raw.pcap
