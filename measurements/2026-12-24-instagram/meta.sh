#!/system/bin/sh
# Meta 24.12: TCP (обход / без обхода) и QUIC (напрямую / WARP) к одним и тем же адресам. Берёт группы сторожа gmw2.sh (3985 без обхода, 3984 с обходом) — он должен идти
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; V=$M/bin/vtgid-arm64
# QUIC: мимо запретов AdGuard и обхода, своя группа 3986
R="-m owner --uid-owner 0 --gid-owner 3986 -p udp"
qr() { iptables -w 2 -t nat $1 OUTPUT $R -j RETURN; iptables -w 2 -t mangle $1 VPN_ZAPRET $R -j RETURN; iptables -w 2 $1 OUTPUT $R --dport 443 -j ACCEPT; }
trap 'qr -D 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP; qr -I
g() { l=$1; G=$2; h=$3; a=$4; shift 4; o=$($V $G -c "$C -sk -o /dev/null -m 4 --resolve $h:443:$a $* -w '%{http_code} %{time_appconnect}' https://$h/"); echo "$h $a $l $o"; }
for k in 1 2 3; do for h in i.instagram.com www.instagram.com graph.instagram.com gateway.instagram.com scontent.cdninstagram.com scontent-hel3-1.cdninstagram.com graph.facebook.com edge-mqtt.facebook.com; do
  ( a=$(ping -c1 -W2 $h | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p')
    g tcp-обход 3984 $h $a & g tcp-без 3985 $h $a & g quic-напрямую 3986 $h $a --http3-only & g quic-warp 3986 $h $a --http3-only --interface warp0 & wait ) & done; wait; done |
awk '{ k = $1 " " $2 " " $3; n[k]++; if ($5 > 0) { ok[k]++; s[k] += $5 } } END { for (k in n) printf "%s %d/%d %.2f\n", k, ok[k], n[k], ok[k] ? s[k] / ok[k] : 0 }' | sort
