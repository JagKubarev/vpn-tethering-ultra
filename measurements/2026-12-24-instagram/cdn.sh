#!/system/bin/sh
# Сервер картинок 157.240.205.63 (scontent-hel3-1.cdninstagram.com): молчит из-за имени или адреса, и отдают ли это имя другие адреса Meta
M=/data/adb/modules/vpn-to-hotspot-usb; H=scontent-hel3-1.cdninstagram.com; A=157.240.205.63
g() { o=$($M/bin/vtgid-arm64 $2 -c "$M/bin/curl -s --capath /apex/com.android.conscrypt/cacerts -o /dev/null -m 5 --resolve $3:443:$4 $5 $6 -w '%{http_code} tls %{time_appconnect} rc %{exitcode}' https://$3/"); echo "$1 | $3 @ $4 | $o"; }
for k in 1 2; do
 g обход 3984 $H $A & g без 3985 $H $A & g "без, имя ya.ru" 3985 ya.ru $A -k & g "без, имя example.com" 3985 example.com $A -k & g "обход, имя ya.ru" 3984 ya.ru $A -k & g warp 3999 $H $A --interface warp0 & wait
 for a in 57.144.74.192 57.144.150.192 57.144.14.192 57.144.152.192 157.240.13.52 157.240.15.63 157.240.205.11 31.13.72.53; do g "обход, другой адрес" 3984 $H $a & done; wait
done | sort
