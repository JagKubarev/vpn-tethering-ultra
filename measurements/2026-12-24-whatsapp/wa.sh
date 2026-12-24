#!/system/bin/sh
# WhatsApp: перезапуск с записью соединений к Meta + серверы (TCP с обходом/без — группы сторожа gmw2.sh 3984/3985; QUIC через обход — 3986). ~45 с
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/wa; rm -rf $T; mkdir -p $T; I="iptables -w 2"; P=com.whatsapp
U=$(stat -c %u /data/data/$P 2>/dev/null); echo "uid $U $(dumpsys package $P | grep -m1 versionName | tr -d ' ')"; grep -E '^(WARP_APPS|OPERA_APPS|ZAPRET_EXCL_APPS)' /data/adb/vpn_tether.conf | grep -c whatsapp
G="-m owner --uid-owner 0 --gid-owner 3986 -p udp"; q() { $I -t nat $1 OUTPUT $G -j RETURN; $I $1 OUTPUT $G --dport 443 -j ACCEPT; }
trap 'q -D 2>/dev/null; kill $TP 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
echo "до: $(ss -tnpe 2>/dev/null | grep -c "uid:$U ")"
tcpdump -i rmnet_data1 -s 200 -w $T/w.pcap '(tcp or udp) and (net 57.140.0.0/14 or net 57.144.0.0/14 or net 157.240.0.0/16 or net 31.13.0.0/16 or net 163.70.128.0/17 or net 185.60.216.0/22 or net 179.60.192.0/22)' >/dev/null 2>&1 & TP=$!; sleep 0.7
am force-stop $P; sleep 1; monkey -p $P -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1; sleep 15
echo "экран: $(dumpsys window | grep mCurrentFocus | sed 's/.*u0 //')"; echo "соединения приложения:"; ss -tne 2>/dev/null | grep "uid:$U " | awk '{print $1, $5}'; kill -INT $TP; sleep 0.4; chmod 755 $T; chmod 644 $T/w.pcap; q -I
g() { l=$1 g=$2 h=$3 p=$4 a=$5; shift 5; o=$($M/bin/vtgid-arm64 $g -c "$M/bin/curl -sk -o /dev/null -m 4 $* --resolve $h:$p:$a -w '%{time_connect} %{time_appconnect}' https://$h:$p/"); echo "$h:$p $a $l $o" >> $T/r.$l.$h.$p; }
for k in 1 2 3; do W=""; for x in web.whatsapp.com:443 g.whatsapp.net:443 graph.whatsapp.com:443 mmg.whatsapp.net:443 static.whatsapp.net:443 pps.whatsapp.net:443 v.whatsapp.net:443; do
 ( h=${x%:*}; p=${x#*:}; a=$(ping -c1 -W2 $h | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'); [ -n "$a" ] || { echo "$h нет-адреса - 0 0" >> $T/r.x.$h; exit; }; g обход 3984 $h $p $a & g без 3985 $h $p $a & g quic 3986 $h $p $a --http3-only & wait ) & W="$W $!"; done; wait $W; done
cat $T/r.* | awk '{k=$1" "$2" "$3; n[k]++; if ($4>0) c[k]++; if ($5>0) {o[k]++; s[k]+=$5}} END {for (k in n) printf "%s TCP %d TLS %d/%d %.2f\n",k,c[k],o[k],n[k],o[k]?s[k]/o[k]:0}' | sort
