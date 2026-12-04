ST=/data/adb/modules/vpn-to-hotspot-usb/status
rs() { ping -c 1 -W 1 "$1" 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'; }
echo "$(date +%T) $(grep -E '^dns_degraded=' $ST) цепочка=$(iptables -w -t nat -S OUTPUT | grep -c VPN_META_DNS) счёт=$(iptables -w -t nat -L VPN_META_DNS -v -n 2>/dev/null | awk 'NR>2 {s+=$1} END {print s+0}') ig=$(rs instagram.com) fb=$(rs www.facebook.com) wa=$(rs web.whatsapp.com) th=$(rs threads.net) ya=$(rs ya.ru)"
