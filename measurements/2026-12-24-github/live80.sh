#!/system/bin/sh
# Рабочий модуль, HTTP на порту 80 (группа 3984): 6 запросов одним соединением через 1 с, K соединений на сайт со сдвигом 1,5 с. + тем же, N новым, - молчит, Y заглушка
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/vt_l80; : > $T; P=; O="-o /dev/null"
for k in $(seq 1 ${K:-8}); do for h in ${SITES:-www.dw.com dw.com soundcloud.com rutracker.org www.facebook.com www.instagram.com www.apple.com}; do u=http://$h/robots.txt
 ( echo "$h $($M/bin/vtgid-arm64 3984 -c "$M/bin/curl -s $O $O $O $O $O $O -m 4 --rate 3600/h -w '%{http_code} %{num_connects} %{redirect_url}\n' $u $u $u $u $u $u" 2>/dev/null | awk '{c="+"; if(NR>1 && $2!="0")c="N"; if($1=="000")c="-"; if($3 ~ /yota/)c="Y"; printf "%s", c}')" >> $T ) & P="$P $!"; done; sleep 1.5; done; wait $P; sort $T | uniq -c; rm -f $T
