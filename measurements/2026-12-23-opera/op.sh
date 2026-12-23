# Серверы Opera (все адреса из журналов модуля + известные): TCP и TLS напрямую и через WARP. 407 — сервер жив и просит вход.
# Группа 3997 — своя у Opera в модуле (мимо AdGuard). sh op.sh
M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64; W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1); D=/data/local/tmp/vtop; rm -rf /data/local/tmp/vtop; mkdir -p $D; chmod 777 $D
A=$( (cat /data/local/tmp/vpn_tether.log /data/local/tmp/vpn_tether.log.prev /data/local/tmp/vpn_tether_op.log | grep -oE '77\.111\.24[4-7]\.[0-9]+:443' | cut -d: -f1; for x in 244.37 244.47 244.209 244.210 245.15 246.14 246.22 246.34 246.40 246.60 246.61 246.63 247.19 247.25 247.26 247.27 247.28 247.34 247.42 247.78 247.79 247.80 247.84 247.106; do echo 77.111.$x; done) | sort -u)
echo "сеть $W, адресов $(echo $A | wc -w)"
one() { r=$($VG 3997 -c "curl -s -k -o /dev/null -m 6 --connect-timeout 4 --interface $3 -x https://$2:443 --proxy-insecure -w '%{http_connect} %{time_connect} %{time_appconnect} %{exitcode}' https://www.example.com/" 2>/dev/null); echo "$1 $2 $r" >> $D/out; }
n=0; for a in $A; do one прямо $a $W & [ -d /sys/class/net/warp0 ] && one warp $a warp0 & n=$((n+1)); [ $((n % 20)) = 0 ] && wait; done; wait
sort $D/out | awk '{print}' ; rm -rf /data/local/tmp/vtop
