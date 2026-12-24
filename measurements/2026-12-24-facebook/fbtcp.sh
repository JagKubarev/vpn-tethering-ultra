#!/system/bin/sh
# TCP к Facebook через обход (3984), по одному соединению за раз: два независимых ряда, без залпа. Плюс Instagram для сравнения
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/fbt; rm -rf $T; mkdir -p $T
row() { for k in 1 2 3; do for h in $2; do a=$(ping -c1 -W2 $h | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'); [ -n "$a" ] || continue
 o=$($M/bin/vtgid-arm64 3984 -c "$M/bin/curl -sk -o /dev/null -m 4 --resolve $h:443:$a -w '%{time_connect} %{time_appconnect} %{http_code}' https://$h/"); echo "$h $a $o" >> $T/$1; done; done; }
row 1 "www.facebook.com graph.facebook.com i.instagram.com" & row 2 "b-api.facebook.com static.xx.fbcdn.net scontent-hel3-1.xx.fbcdn.net" & wait
cat $T/*; rm -rf $T
