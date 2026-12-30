cd /data/local/tmp/un/wp; W=$(sed -n 's/^wan=//p' /data/adb/modules/vpn-to-hotspot-usb/status)
tcpdump -i $W -n -s 0 -w u.pcap udp and dst port 4443 and dst host 162.159.198.2 >/dev/null 2>&1 & T=$!; sleep 1
sh sni.sh 2 "ya.ru www.google.com mail.ru" 4443 без; kill $T; sleep 0.5; chmod 644 u.pcap; iptables -t mangle -S VPN_ZAPRET | grep -c "gid-owner 3999 -j RETURN"; ip link show warp8 2>&1 | head -1
