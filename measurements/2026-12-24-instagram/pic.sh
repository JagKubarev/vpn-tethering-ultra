#!/system/bin/sh
# Настоящая картинка (og:image публичной страницы instagram) через разные адреса Meta; ссылку не печатаем
M=/data/adb/modules/vpn-to-hotspot-usb; H=scontent-hel3-1.cdninstagram.com; D=/data/local/tmp/igpic; mkdir -p $D; CA=/apex/com.android.conscrypt/cacerts
c() { G=$1; shift; $M/bin/vtgid-arm64 $G -c "$M/bin/curl -s --capath $CA $*"; }
for p in instagram natgeo nasa; do c 3984 "-m 9 -L -A 'facebookexternalhit/1.1' https://www.instagram.com/$p/" > $D/$p.html; u=$(grep -oE 'property="og:image" content="[^"]*"' $D/$p.html | sed 's/.*content="//; s/"$//; s/&amp;/\&/g' | head -1); [ -n "$u" ] && break; done
h=$(echo "$u" | sed -n 's#https://\([^/]*\)/.*#\1#p'); echo "страница $(wc -c < $D/$p.html) Б, картинка на: ${h:-нет}"; [ -n "$h" ] || exit
f() { o=$(c $2 "-m 7 -o $D/o.$5 --resolve $3:443:$4 $6 $7 -w '%{http_code} %{size_download} tls %{time_appconnect} всего %{time_total} rc %{exitcode}' '$(echo "$u" | sed "s#https://[^/]*#https://$3#")'"); echo "$1 | $3 @ $4 | $o $(md5sum < $D/o.$5 2>/dev/null | cut -c1-8)"; }
n=0; for a in 157.240.205.63 31.13.72.53 57.144.74.192 157.240.13.52; do n=$((n+1)); f обход 3984 $H $a $n & done; f warp 3999 $H 157.240.205.63 w --interface warp0 & f "обход, своё имя" 3984 $h $(ping -c1 -W2 $h | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p') s & wait
ok=0; k=0; while [ $k -lt 4 ]; do for i in 1 2 3 4 5; do ( c 3984 "-m 3 -o /dev/null --resolve $H:443:157.240.205.63 -w '%{http_code}\n' https://$H/" > $D/k.$k.$i ) & done; wait; k=$((k+1)); done; echo "обход к 157.240.205.63: прошло $(cat $D/k.* | grep -c 204) из 20"
rm -rf $D
