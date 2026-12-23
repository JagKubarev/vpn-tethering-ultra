# Имя на адресе из списка «по адресу» — с приёмами, без имени — без. Число пакетов с данными от нас до первого ответа (без приёмов — 1)
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; W=$(grep '^wan=' $M/status | cut -d= -f2); V=/data/local/tmp/rs; mkdir -p $V
busybox timeout 9 tcpdump -s 120 -ni $W -w $V/p >/dev/null 2>&1 & sleep 1
for x in "dns.google 8.8.8.8" "8.8.8.8 8.8.8.8" "cloudflare-dns.com 1.1.1.1" "1.1.1.1 1.1.1.1" "dns.quad9.net 9.9.9.9" "9.9.9.9 9.9.9.9"; do
 set -- $x; r=""; [ "$1" = "$2" ] || r="--resolve $1:443:$2"
 $VG 3999 -c "$C -sk -o /dev/null -m 4 --interface $W $r -w '$1 $2 %{local_port} %{time_appconnect}\n' https://$1/"
done > $V/r; wait
tcpdump -nr $V/p 2>/dev/null > $V/t
while read n a p t; do
 echo "$n на $a: TLS $t, пакетов до ответа: $(awk -v o=".$p > $a.443:" -v b="$a.443 > " -v q=".$p:" '!f&&index($0,o)&&$NF+0>0{n++} index($0,b)&&index($0,q)&&$NF+0>0{f=1} END{print n+0}' $V/t)"
done < $V/r; rm -rf $V
