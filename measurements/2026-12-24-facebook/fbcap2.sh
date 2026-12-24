#!/system/bin/sh
# Серверы капчи Facebook: от имени приложения (uid) и мимо AdGuard (3984). sh fbcap2.sh UID
M=/data/adb/modules/vpn-to-hotspot-usb; U=$1; B=/data/local/tmp/fbcurl; T=/data/local/tmp/fbc; rm -rf $T; mkdir $T; cp $M/bin/curl $B; chmod 755 $B; trap 'rm -rf $B $T' EXIT
W="-w '%{remote_ip} %{time_connect} %{time_appconnect} %{http_code} rc=%{exitcode}'"
for h in www.fbsbx.com m.facebook.com www.facebook.com www.google.com www.gstatic.com www.recaptcha.net client-api.arkoselabs.com meta-api.arkoselabs.com static.xx.fbcdn.net scontent.xx.fbcdn.net; do
 ( a=$(ping -c1 -W2 $h 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'); [ -n "$a" ] || { echo "$h нет адреса" > $T/$h; exit; }
 for k in 1 2; do c="$B -sk -o /dev/null -m 6 --resolve $h:443:$a $W https://$h/"; echo "$h прил. $(su $U -c "$c" 2>&1)"; echo "$h мимо  $($M/bin/vtgid-arm64 3984 -c "$c" 2>&1)"; done > $T/$h ) & sleep 0.4; done; wait; cat $T/*
