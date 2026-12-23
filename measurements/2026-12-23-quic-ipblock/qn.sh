#!/system/bin/sh
# Стенд 23.12 (не часть модуля): QUIC с разными именами к адресам, закрытым по TCP. qn.sh КРУГОВ
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; G=3986; W=$(grep '^wan=' $M/status | cut -d= -f2); D=/data/local/tmp/qb; mkdir -p $D; rm -f $D/r.*
rules() {
    iptables -w 2 -t nat $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j RETURN
    iptables -w 2 -t mangle $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x00100000/0x00100000
    iptables -w 2 -t mangle $1 VPN_ZAPRET -m connmark --mark 0x00100000/0x00100000 -j RETURN
    iptables -w 2 -t filter $1 VPN_ZAPRET_QUIC -m connmark --mark 0x00100000/0x00100000 -j RETURN 2>/dev/null
    iptables -w 2 -t filter $1 ADGUARD_OUTPUT -m connmark --mark 0x00100000/0x00100000 -j RETURN 2>/dev/null
}
trap 'rules -D 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP; rules -I
N=${1:-5}; A4=${A4:-157.240.205.174 157.240.205.60 31.13.72.174 157.240.205.63}
NM=${NM:-www.instagram.com example.com ya.ru gosuslugi.ru vk.com www.google.com}
SRC=$(ip -4 addr show dev $W | sed -n "s/.*inet \([0-9.]*\).*/\1/p" | head -1)
(busybox timeout 170 tcpdump -vni $W "udp port 443 and (net 157.240.205.0/24 or host 31.13.72.174) or (icmp and dst host $SRC) or (tcp[13]=18 and dst host $SRC and net 157.240.205.0/24)" > $D/r.dump 2>/dev/null &)
one() { r=$($VG $G -c "$C -sk -o /dev/null -m 4 $5 --interface $4 --resolve $3:443:$2 -w '%{http_code} %{time_connect}' https://$3/"); echo "$2 $1 $3 $r" >> $D/r.$2.$1.$3; }
echo "=== $(date '+%d.%m %T') wan=$W кругов=$N"; k=0
while [ $k -lt $N ]; do
    for a in $A4; do
        for n in $NM; do one прямо $a $n $W --http3-only & one warp $a $n warp0 --http3-only & done
        one контроль 104.16.123.96 www.cloudflare.com $W --http3-only &
        one tcp $a www.instagram.com $W --http1.1 &
        wait
    done; k=$((k+1)); done
cat $D/r.[0-9]* | awk '{k=$1" "$2" "$3; n[k]++; if($4+0>=100)ok[k]++; if($5+0>0)c[k]++} END{for(k in n)print k, (ok[k]+0)"/"n[k], "соединилось", c[k]+0}' | sort
for x in $(ps -ef | grep "tcpdump -vni.*157.240.205.0" | grep -v grep | awk '{print $2}'); do kill $x; done; sleep 0.5
awk '/^[0-9][0-9]:/{ttl=$0; sub(/.*ttl /,"",ttl); sub(/,.*/,"",ttl); id=$0; sub(/.* id /,"",id); sub(/,.*/,"",id); next}
/^ +[0-9.]+ > /{ if($0~/ICMP/) print "ICMP от",$1,"ttl",ttl,"id",(id==0?"0":"не 0"); else if($0~/Flags \[S\.\]/) print "SYN-ACK от",$1,"ttl",ttl}' $D/r.dump | sort | uniq -c | sort -rn | head -20
echo "=== конец $(date +%T)"
