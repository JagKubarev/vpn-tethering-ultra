#!/system/bin/sh
# Контроль: молчит Google или стенд? Одни и те же имена четырьмя путями: raw (мимо обхода), обход, WARP, свежим портом
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl
A="iptables -w 2 -t nat"; $A -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner 3985 -j RETURN; $A -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner 3984 -j RETURN
iptables -w 2 -t mangle -I VPN_ZAPRET 1 -m owner --gid-owner 3985 -j RETURN
trap '$A -D OUTPUT -m owner --uid-owner 0 --gid-owner 3985 -j RETURN; $A -D OUTPUT -m owner --uid-owner 0 --gid-owner 3984 -j RETURN; iptables -w 2 -t mangle -D VPN_ZAPRET -m owner --gid-owner 3985 -j RETURN' EXIT
g() { l=$1; gid=$2; h=$3; shift 3; $M/bin/vtgid-arm64 $gid -c "$C -s -k -m 4 -o /dev/null $* -w '%{http_code} tcp %{time_connect} tls %{time_appconnect} ip %{remote_ip}' https://$h/" | sed "s|^|$l $h |"; echo; }
date +%T
for h in ya.ru www.google.com mail.google.com gmail.googleapis.com www.gstatic.com android.clients.google.com; do g raw 3985 $h & g обход 3984 $h & g warp 3999 $h --interface warp0 & g quic 3985 $h --http3-only & wait; done | grep . | sort
