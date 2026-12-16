#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64; G=3984
CA=/apex/com.android.conscrypt/cacerts
W=$(grep '^wan=' $M/status | cut -d= -f2)
iptables -w 2 -t nat -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN
iptables -w 2 -t mangle -I OUTPUT 1 -o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000
iptables -w 2 -t mangle -I VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN
for ip in 157.240.205.35 31.13.72.36; do
  for hh in www.facebook.com example.com; do echo "http $ip Host $hh: $($VG $G -c "curl -s -o /dev/null -m 6 --interface $W -H 'Host: $hh' -w '%{http_code} %{time_connect} %{size_download}' http://$ip/; echo \" \$?\"")"; done
done
ip -o link | grep -oE "warp[0-9a-z]*|tun[0-9]+" | sort -u
iptables -w 2 -t mangle -D VPN_ZAPRET -m connmark --mark 0x08000000/0x08000000 -j RETURN
iptables -w 2 -t mangle -D OUTPUT -o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000
iptables -w 2 -t nat -D OUTPUT -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN
