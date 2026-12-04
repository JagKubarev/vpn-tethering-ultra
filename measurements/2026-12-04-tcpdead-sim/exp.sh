#!/system/bin/sh
# Опыт: свой dnsproxy (root, группа 3999) при «TCP мёртв» (REJECT TCP 3999 на WAN) и правиле DoH -> WARP
W=$(grep '^wan=' /data/adb/modules/vpn-to-hotspot-usb/status | cut -d= -f2)
B=/data/adb/modules/vpn-to-hotspot-usb/bin/dnsproxy-arm64
BB=$(command -v busybox || echo /data/adb/ksu/bin/busybox)
D=/data/local/tmp/vtsim
for t in iptables ip6tables; do
    $t -w -N VTX 2>/dev/null; $t -w -F VTX
    $t -w -A VTX -o "$W" -p tcp -m owner --uid-owner 0 --gid-owner 3999 -j REJECT --reject-with tcp-reset
    $t -w -A VTX -o "$W" -p udp -m owner --uid-owner 0 --gid-owner 3999 ! --dport 53 -j REJECT
    $t -w -I OUTPUT 1 -j VTX
done
n=$(iptables -w -t mangle -S VPN_WARP_OUT | grep -n "uid-owner 0-9999" | cut -d: -f1); n=$((n - 1))
iptables -w -t mangle -I VPN_WARP_OUT $n -p tcp -m owner --uid-owner 0 --gid-owner 3999 -j VPN_WARP_SET
echo "правило DoH -> WARP на позиции $n"
echo "-- свой dnsproxy :5399 (как основной: -u dns.google, bootstrap UDP 53 + DoH по IP)"
su -g 3999 -c "$B -l 127.0.0.1 -p 5399 --timeout=3s -u https://dns.google/dns-query -b 77.88.8.8:53 -b 1.1.1.1:53 -b https://1.1.1.1/dns-query -v > $D/exp-dnsproxy.log 2>&1 &"
sleep 2
for n in example.com github.com wikipedia.org; do
    echo "-- $n:"; $BB timeout 8 $BB nslookup $n 127.0.0.1:5399 2>&1 | tail -3
done
echo "-- mangle 3999:"; iptables -w -t mangle -L VPN_WARP_OUT -v -n | grep 3999
echo "-- VTX v4:"; iptables -w -L VTX -v -n | grep REJECT
echo "-- VTX v6:"; ip6tables -w -L VTX -v -n | grep REJECT
pkill -f "dnsproxy-arm64 -l 127.0.0.1 -p 5399"
iptables -w -t mangle -D VPN_WARP_OUT -p tcp -m owner --uid-owner 0 --gid-owner 3999 -j VPN_WARP_SET
for t in iptables ip6tables; do $t -w -D OUTPUT -j VTX; $t -w -F VTX; $t -w -X VTX; done
echo "-- журнал своего dnsproxy (ошибки, адреса):"
grep -a -i -E "dns.google|8\.8\.|refused|failed|succeeded" $D/exp-dnsproxy.log | grep -v "1.1.1.1" | cut -c1-240 | head -25
