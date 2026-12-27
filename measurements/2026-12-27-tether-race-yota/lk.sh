#!/system/bin/sh
# lk.sh СЕКУНД — на раздающем: пакеты клиента мимо VPN. Пишет в /data/local/tmp/lk: pcap.txt (снято с rmnet), ss (сокеты к стойкам с uid), st (режим, туннель, правила гонок раз в 0,3 с)
M=/data/adb/modules/vpn-to-hotspot-usb; O=/data/local/tmp/lk; rm -rf /data/local/tmp/lk; mkdir -p $O; W=$(sed -n "s/^wan=//p" $M/status); [ -n "$W" ] || W=$(ip -o -4 addr | sed -n "s/.*: \(rmnet_data[0-9]*\) .*/\1/p" | tail -n 1)
F="host 143.198.248.7 or host 104.18.27.120 or host 8.8.4.4 or port 53 or (icmp and host 1.0.0.1)"; for a in $(iptables -w 5 -S VPN_YT_RAMPQ | sed -n 's/.*-d \([0-9./]*\) .*REJECT.*/\1/p' | sort -u); do F="$F or net $a"; done
tcpdump -ni $W -tt -s 120 "$F" > $O/pcap.txt 2>$O/err & D=$!; trap 'kill $D 2>/dev/null' EXIT; trap 'exit 1' INT TERM
echo "начало $(date +%s.%N) $W"; e=$(($(date +%s) + $1))
while [ $(date +%s) -lt $e ]; do t=$(date +%s.%N); echo "$t $(sed -n 's/^mode=//p' $M/status) туннель=$(ls /sys/class/net | grep -c '^tun[0-9]') гонки=$(iptables -w 5 -t nat -S PREROUTING | grep -c VPN_YT_RACE_T) rl=$(cat /proc/sys/net/ipv4/conf/wlan2/route_localnet) guard=$(iptables -w 5 -S VPN_TETHER_GUARD 2>/dev/null | grep -c DROP)" >> $O/st
 ss -tunpeH 2>/dev/null | grep -E '\]?:443 ' | grep -E '173\.194\.|74\.125\.|142\.25[01]\.|172\.21[67]\.|143\.198|104\.18\.27\.120' | sed "s/^/$t /" >> $O/ss; sleep 0.3; done; kill $D; echo конец
