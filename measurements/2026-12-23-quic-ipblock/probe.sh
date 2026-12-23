#!/system/bin/sh
# Стенд 23.12 (не часть модуля): кто и на что отказывает: мусор вместо QUIC, другие порты UDP, отказ на SYN
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; G=3986; W=$(grep '^wan=' $M/status | cut -d= -f2); D=/data/local/tmp/qb; mkdir -p $D; rm -f $D/p.*
rules() {
    iptables -w 2 -t nat $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j RETURN
    iptables -w 2 -t mangle $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x00100000/0x00100000
    iptables -w 2 -t mangle $1 VPN_ZAPRET -m connmark --mark 0x00100000/0x00100000 -j RETURN
    iptables -w 2 -t filter $1 VPN_ZAPRET_QUIC -m connmark --mark 0x00100000/0x00100000 -j RETURN 2>/dev/null
    iptables -w 2 -t filter $1 ADGUARD_OUTPUT -m connmark --mark 0x00100000/0x00100000 -j RETURN 2>/dev/null
}
trap 'rules -D 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP; rules -I
SRC=$(ip -4 addr show dev $W | sed -n "s/.*inet \([0-9.]*\).*/\1/p" | head -1)
echo "=== $(date '+%d.%m %T')"
(busybox timeout 40 tcpdump -vni $W "icmp and dst host $SRC or (tcp[13]&4!=0 and dst host $SRC and (net 157.240.205.0/24 or host 31.13.72.174))" > $D/p.dump 2>/dev/null &); sleep 1
for a in 157.240.205.174 157.240.205.60 157.240.205.63 31.13.72.174 31.13.72.1 157.240.0.174 162.159.136.232; do
    for p in 443 3478 50000; do for i in 1 2 3; do echo "$a:$p $(echo hello-$i | $VG $G -c "busybox nc -u -w 2 $a $p" 2>&1 | head -c 60)" >> $D/p.u & done; done; wait
    echo "$a SYN: $($VG $G -c "$C -s -o /dev/null -m 3 --interface $W -w '%{time_connect} всего %{time_total} код %{exitcode} %{errormsg}' http://$a:443/")"
done
sleep 1; for x in $(ps -ef | grep "tcpdump -vni.*157.240.205.0" | grep -v grep | awk '{print $2}'); do kill $x; done; sleep 0.3
awk '/^[0-9][0-9]:/{t=$0; sub(/.*ttl /,"",t); sub(/,.*/,"",t); next} /^ +[0-9.]+ > /{ if($0~/ICMP/){m=$0; sub(/.*ICMP /,"",m); sub(/, length.*/,"",m); print "ICMP",$1,"ttl",t,m} else if($0~/Flags \[R/) print "RST",$1,"ttl",t}' $D/p.dump | sort | uniq -c
echo "=== конец $(date +%T)"
