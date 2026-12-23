# DSCP и TTL входящих пакетов мобильной сети по источникам (узел Geedge с правилом шейпера переписывает DSCP)
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; VG=$M/bin/vtgid-arm64; W=$(grep '^wan=' $M/status | cut -d= -f2); V=/data/local/tmp/tos; mkdir -p $V
busybox timeout 28 tcpdump -s 60 -ni $W -w $V/p >/dev/null 2>&1 & sleep 1
for u in https://1.1.1.1/ https://8.8.8.8/ https://ya.ru/ https://vk.com/ https://www.google.com/ https://i.ytimg.com/ https://mirror.yandex.ru/ https://speed.cloudflare.com/__down?bytes=1000000 https://github.com/ https://www.youtube.com/; do
 $VG 3999 -c "$C -sk -o /dev/null -m 6 --interface $W -w '%{remote_ip} %{http_code} $u\n' '$u'"
done; wait
echo "источник tos ttl пакетов"; tcpdump -v -nr $V/p 2>/dev/null | awk '/^[0-9:.]+ IP /{t="";l="";for(i=1;i<NF;i++){if($i=="(tos")t=$(i+1);if($i=="ttl")l=$(i+1)}next} / > /{split($1,a,".");s=a[1]"."a[2]"."a[3]"."a[4];if(s!~/^10\./)k[s" "t" "l]++} END{for(x in k)print x,k[x]}' | sort -k4 -nr | head -40
rm -rf $V
