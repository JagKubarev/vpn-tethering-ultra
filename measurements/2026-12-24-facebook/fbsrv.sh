#!/system/bin/sh
# Серверы Facebook: TCP с обходом (3984) и без (3985, группы сторожа gmw2.sh), QUIC через обход (3986). По 3 раза
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/fbs; rm -rf $T; mkdir -p $T; I="iptables -w 2"
G="-m owner --uid-owner 0 --gid-owner 3986 -p udp"; q() { $I -t nat $1 OUTPUT $G -j RETURN; $I $1 OUTPUT $G --dport 443 -j ACCEPT; }
trap 'q -D 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP; q -I
g() { l=$1 g=$2 h=$3 a=$4; shift 4; o=$($M/bin/vtgid-arm64 $g -c "$M/bin/curl -sk -o /dev/null -m 4 $* --resolve $h:443:$a -w '%{time_connect} %{time_appconnect} %{http_code}' https://$h/"); echo "$h $a $l $o" >> $T/$l.$h; }
for k in 1 2 3; do W=""; for h in www.facebook.com m.facebook.com b-api.facebook.com b-graph.facebook.com graph.facebook.com api.facebook.com web.facebook.com gateway.facebook.com static.xx.fbcdn.net scontent.xx.fbcdn.net scontent-hel3-1.xx.fbcdn.net scontent-arn2-1.xx.fbcdn.net video-hel3-1.xx.fbcdn.net video-arn2-1.xx.fbcdn.net connect.facebook.net; do
 ( a=$(ping -c1 -W2 $h | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'); [ -n "$a" ] || { echo "$h нет-адреса" >> $T/x.$h; exit; }; g обход 3984 $h $a & g без 3985 $h $a & g quic 3986 $h $a --http3-only & wait ) & W="$W $!"; done; wait $W; done
cat $T/* | awk 'NF < 4 {print; next} {k=$1" "$2; ks[k]=1; n[k" "$3]++; if ($5>0) {o[k" "$3]++; s[k" "$3]+=$5}} END {for (k in ks) {printf "%-34s %-16s", substr(k,1,index(k," ")-1), substr(k,index(k," ")+1); split("обход без quic",z," "); for (i=1;i<=3;i++) {x=k" "z[i]; printf " | %s %d/%d %.2f", z[i], o[x], n[x], o[x]?s[x]/o[x]:0}; print ""}}' | sort
