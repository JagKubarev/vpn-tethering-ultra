#!/system/bin/sh
# Стенд 23.12 (не часть модуля): адреса, где TCP напрямую не соединяется, а через WARP жив и есть QUIC.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; G=3986; W=$(grep '^wan=' $M/status | cut -d= -f2); D=/data/local/tmp/qb; mkdir -p $D; rm -f $D/f.*
rules() {
    iptables -w 2 -t nat $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j RETURN
    iptables -w 2 -t mangle $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x00100000/0x00100000
    iptables -w 2 -t mangle $1 VPN_ZAPRET -m connmark --mark 0x00100000/0x00100000 -j RETURN
    iptables -w 2 -t filter $1 VPN_ZAPRET_QUIC -m connmark --mark 0x00100000/0x00100000 -j RETURN 2>/dev/null
    iptables -w 2 -t filter $1 ADGUARD_OUTPUT -m connmark --mark 0x00100000/0x00100000 -j RETURN 2>/dev/null
}
trap 'rules -D 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP; rules -I
c() { $VG $G -c "$C -sk -o /dev/null -m 4 $1"; }
one() { h=$1; ip=$2
    [ -n "$ip" ] || ip=$($VG $G -c "$C -s -m 6 --interface $W -H accept:application/dns-json 'https://1.1.1.1/dns-query?name=$h&type=A'" | grep -oE '"data":"[0-9.]+"' | grep -oE '[0-9.]+' | head -1)
    [ -n "$ip" ] || { echo "$h нет_адреса" > $D/f.$h; return; }
    t=$(c "--interface $W -w '%{time_connect}' http://$ip:443/"); w=$(c "--interface warp0 -w '%{time_connect}' http://$ip:443/")
    q=$(c "--interface warp0 --http3-only --resolve $h:443:$ip -w '%{http_code}' https://$h/")
    echo "$h $ip tcp_прямо=$t tcp_warp=$w quic_warp=$q" > $D/f.$h; }
echo "=== $(date '+%d.%m %T') wan=$W $(ip -br addr show warp0 | cut -c1-40)"; n=0
for x in $LIST; do one ${x%%=*} $(echo "$x" | sed -n 's/.*=//p') & n=$((n+1)); [ $((n % 12)) = 0 ] && wait; done; wait
cat $D/f.* | sort -t= -k2
