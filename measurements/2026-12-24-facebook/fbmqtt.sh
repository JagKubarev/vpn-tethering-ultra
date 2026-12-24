#!/system/bin/sh
# edge-mqtt.facebook.com: TLS с этим именем на разных адресах Meta, через обход мимо AdGuard (3984) и без обхода (3985). По 3 раза
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/fbm; rm -rf $T; mkdir $T; trap 'rm -rf $T' EXIT; H=edge-mqtt.facebook.com
g() { o=$($M/bin/vtgid-arm64 $2 -c "$M/bin/curl -s -o /dev/null -m 5 --capath /apex/com.android.conscrypt/cacerts --resolve $H:443:$1 -w '%{time_connect} %{time_appconnect} %{exitcode}' https://$H/"); echo "$1 $3 $o" >> $T/$1.$3; }
for a in 31.13.72.5 57.144.74.5 57.144.34.5 57.144.186.5 57.144.222.5 157.240.205.5 157.240.200.5 157.240.30.5 57.144.154.5; do ( for k in 1 2 3; do g $a 3984 обход; done ) & [ $a = 31.13.72.5 ] && ( for k in 1 2 3; do g $a 3985 без; done ) & sleep 0.3; done; wait
cat $T/* | awk '{k=$1" "$2; n[k]++; if ($3>0) c[k]++; if ($4>0) {t[k]++; s[k]+=$4}} END {for (k in n) printf "%-24s TCP %d/%d TLS %d/%d %.2f с\n", k, c[k], n[k], t[k], n[k], t[k]?s[k]/t[k]:0}' | sort
