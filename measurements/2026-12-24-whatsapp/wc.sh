#!/system/bin/sh
# WhatsApp: отвечают ли адреса серверов сообщений по TCP (443, 5222, 80), напрямую (группа 3984 сторожа gmw2.sh) и через WARP. ~30 с
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/wc; rm -rf $T; mkdir -p $T
c() { l=$1 g=$2 a=$3 p=$4; shift 4; o=$($M/bin/vtgid-arm64 $g -c "$M/bin/curl -s -o /dev/null -m 3 $* -w '%{time_connect}' http://$a:$p/"); echo "$a:$p $l $o" >> $T/$l.$a.$p; }
for k in 1 2 3; do for a in 31.13.72.48 57.144.75.33 57.144.75.32 157.240.205.61 57.144.223.33 57.144.245.33 31.13.84.51 157.240.200.61; do for p in 443 5222 80; do c прямо 3984 $a $p & c warp 3999 $a $p --interface warp0 & done; done; wait; done
cat $T/* | awk '{k=$1" "$2; n[k]++; if ($3>0) {o[k]++; s[k]+=$3}} END {for (k in n) printf "%s %d/%d %.2f\n",k,o[k],n[k],o[k]?s[k]/o[k]:0}' | sort; rm -rf $T
i=0; while [ $i -lt 12 ]; do for s in 5354 5355; do /data/adb/ksu/bin/busybox nslookup g.whatsapp.net 127.0.0.1:$s 2>/dev/null | grep -oE '(31|57|157)\.[0-9.]+' | sed "s/^/$s /"; done; sleep 0.3; i=$((i+1)); done | sort | uniq -c
