#!/system/bin/sh
# QUIC к Meta напрямую: через обход модуля (o) и без обхода (b), каждый раз новое соединение и порт. sh q1.sh КРУГОВ
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/q1; rm -rf $T; mkdir -p $T; I="iptables -w 2"
A="-m owner --uid-owner 0 --gid-owner 3986 -p udp"; B="-m owner --uid-owner 0 --gid-owner 3983 -p udp"
rul() { for x in "$A" "$B"; do $I -t nat $1 OUTPUT $x -j RETURN; $I $1 OUTPUT $x --dport 443 -j ACCEPT; done; $I -t mangle $1 VPN_ZAPRET $B -j RETURN; }
trap 'rul -D 2>/dev/null; kill $TP 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP; rul -I
tcpdump -i rmnet_data1 -nn -v 'icmp[0]=3' > $T/icmp 2>/dev/null & TP=$!
g() { l=$1 G=$2 h=$3 a=$4 f=$5; shift 5; o=$($M/bin/vtgid-arm64 $G -c "$M/bin/curl -sk -o /dev/null -m 4 --http3-only --resolve $h:443:$a $* -w '%{time_appconnect}' https://$h/"); echo "$l $h $a $o" >> $T/r.$f; }
P="www.instagram.com=57.144.74.192 scontent-arn2-1.cdninstagram.com=31.13.72.53 scontent-hel3-1.cdninstagram.com=157.240.205.63 scontent.cdninstagram.com=57.144.150.192 scontent.xx.fbcdn.net=57.144.74.128 i.instagram.com=57.144.74.196"
k=0; while [ $k -lt ${1:-6} ]; do n=0; for p in $P; do n=$((n+1)); g o 3986 ${p%=*} ${p#*=} $k.$n.o & g b 3983 ${p%=*} ${p#*=} $k.$n.b & [ $k -lt 2 ] && { g w 3983 ${p%=*} ${p#*=} $k.$n.w --interface warp0 & }; done; for w in $(jobs -p); do [ $w = $TP ] || wait $w; done; k=$((k+1)); done
cat $T/r.* | awk '{k=$1" "$2" "$3; n[k]++; if ($4>0) {ok[k]++; s[k]+=$4}} END {for (k in n) printf "%s %d/%d %.2f\n",k,ok[k],n[k],ok[k]?s[k]/ok[k]:0}' | sort -k3,3 -k1,1
echo "ICMP: $(grep -c unreachable $T/icmp)"; grep -B1 unreachable $T/icmp | grep -oE 'ttl [0-9]+|> .*' | cut -c1-90 | sort | uniq -c | sort -rn | head -12; rm -rf $T
