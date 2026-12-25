#!/system/bin/sh
# стенд: Google Play (vending 10134, downloads 10079) мимо гонки — к стойкам малого окна; 15 минут, правила снимает за собой. Рядом запись начала пакетов
cd /data/local/tmp; W=$(sed -n 's/^wan=//p' /data/adb/modules/vpn-to-hotspot-usb/status); I="iptables -w 5 -t nat"; P=""
d() { for u in 10134 10079; do while $I -D OUTPUT -p tcp --dport 443 -m owner --uid-owner $u -j RETURN 2>/dev/null; do :; done; done; }
trap 'd; [ -n "$P" ] && kill $P 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
timeout 900 tcpdump -Uni $W -s 110 -c 150000 -w play.pcap "tcp port 443 and (net 74.125.96.0/19 or net 173.194.0.0/16 or net 188.170.0.0/16 or net 74.125.0.0/18 or net 74.125.128.0/17)" >/dev/null 2>&1 & P=$!
e=$(($(date +%s) + 900)); while [ $(date +%s) -lt $e ]; do
 n=$($I -S OUTPUT | grep "^-A" | grep -n "j VPN_YT_RACE" | head -1 | cut -d: -f1); m=$($I -S OUTPUT | grep "^-A" | grep -n "uid-owner 10134 -j RETURN" | head -1 | cut -d: -f1)
 [ -n "$n" ] && { [ -z "$m" ] || [ "$m" -gt "$n" ]; } && { d; for u in 10134 10079; do $I -I OUTPUT $n -p tcp --dport 443 -m owner --uid-owner $u -j RETURN; done; }
 sleep 3 & wait $!; done
