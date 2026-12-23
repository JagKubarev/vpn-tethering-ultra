#!/system/bin/sh
# DoH напрямую (мимо nfqws и VPN): по адресу без SNI и с именем на том же адресе. Свой gid 3986.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; G=3986; MK=0x00100000; N=${1:-10}
W=$(grep '^wan=' $M/status | cut -d= -f2); D=/data/local/tmp/ns; mkdir -p $D; rm -f $D/r.*
rules() {
    iptables -w 2 -t nat $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j RETURN
    iptables -w 2 -t mangle $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark $MK/$MK
    iptables -w 2 -t mangle $1 VPN_ZAPRET -m connmark --mark $MK/$MK -j RETURN
    iptables -w 2 -t filter $1 ADGUARD_OUTPUT -m connmark --mark $MK/$MK -j RETURN 2>/dev/null
}
trap 'rules -D 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
rules -I; Q='dns-query?dns=q80BAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB'
echo "=== $(date '+%d.%m %T') сеть $(sed -n 's/^net_label=//p' $M/status) wan=$W кругов=$N"
one() { # метка имя|адрес адрес
    if [ "$2" = "$3" ]; then a=""; else a="--resolve $2:443:$3"; fi
    r=$($VG $G -c "$C -sk -o /dev/null -m 5 --interface $W $a -H accept:application/dns-message -w '%{http_code} %{time_connect} %{time_appconnect}' 'https://$2/$Q'")
    echo "$1 $r" >> $D/r.$1.$k
}
k=0; while [ $k -lt $N ]; do
    one имя_1.1.1.1 cloudflare-dns.com 1.1.1.1 &
    one имя_104.16.248.249 cloudflare-dns.com 104.16.248.249 &
    one имя_104.16.249.249 cloudflare-dns.com 104.16.249.249 &
    one имя_162.159.137.232 cloudflare-dns.com 162.159.137.232 &
    one ya.ru_104.16.248.249 ya.ru 104.16.248.249 &
    one discord_104.16.248.249 discord.com 104.16.248.249 &
    one zapret.moe_1.1.1.1 dns.zapret.moe 1.1.1.1 &
    one zapret.moe_104.16.248.249 dns.zapret.moe 104.16.248.249 &
    wait; k=$((k + 1)); sleep 1
done
cat $D/r.* | awk '{n[$1]++; if($2==200)ok[$1]++; if($3>0)c[$1]++; if($4>0){t[$1]++; s[$1]+=$4}} END{for(k in n)printf "%-32s ответ %d/%d  TCP %d  TLS %d  ср. TLS %.2f c\n",k,ok[k],n[k],c[k],t[k],t[k]?s[k]/t[k]:0}' | sort
rm -rf $D
