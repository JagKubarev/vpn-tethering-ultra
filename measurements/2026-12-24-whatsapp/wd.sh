#!/system/bin/sh
# WhatsApp: 22 с как есть и 22 с с временной подменой 31.13.72.48 -> 57.144.75.33 (правило снимается само). Считает байты от сервера сообщений
D="OUTPUT -p tcp -d 31.13.72.48 -j DNAT --to-destination 57.144.75.33"; T=/data/local/tmp/wd; P=com.whatsapp; mkdir -p $T
trap 'while iptables -w 2 -t nat -D $D 2>/dev/null; do :; done; kill $TP 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP
for v in как_есть подмена; do [ $v = подмена ] && iptables -w 2 -t nat -I $D
 am force-stop $P; sleep 1; tcpdump -i rmnet_data1 -U -w $T/$v.p 'tcp and (host 31.13.72.48 or host 57.144.75.33 or host 57.144.75.32)' >/dev/null 2>&1 & TP=$!; sleep 0.6
 monkey -p $P -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1; sleep 22; kill -INT $TP; sleep 0.5; tcpdump -nn -tt -r $T/$v.p 2>/dev/null > $T/$v
 echo "== $v $(date +%T)"; head -14 $T/$v | cut -c7-130; logcat -d -t 3000 --pid=$(pidof $P | cut -d" " -f1) 2>/dev/null | grep -oE "bytesSent=[0-9]+.*bytesRecv=[0-9]+" | tail -n 3; awk '{l=$NF+0; s=$3; d=$5; sub(/:$/,"",d); if (s ~ /^10\./) {o[d]++; ob[d]+=l} else {i[s]++; ib[s]+=l}; k[s ~ /^10\./ ? d : s]=1} END {for (x in k) printf "%s туда %d пак %d Б, обратно %d пак %d Б\n",x,o[x],ob[x],i[x],ib[x]}' $T/$v
done
