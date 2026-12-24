#!/system/bin/sh
# Facebook через AdGuard (uid приложения) и мимо него (группа 3984), оба через обход; вперемежку, по одному. sh fbag.sh UID
M=/data/adb/modules/vpn-to-hotspot-usb; U=$1
B=/data/local/tmp/fbcurl; cp $M/bin/curl $B; chmod 755 $B; trap 'rm -f $B' EXIT   # папку модуля приложение не видит
C="$B -sk -o /dev/null -m 5 --capath /apex/com.android.conscrypt/cacerts"         # -k: AdGuard подставляет свой сертификат
iptables -t nat -S ADGUARD_OUTPUT | grep -q "uid-owner $U -j RETURN" && echo "uid $U: в исключениях AdGuard" || echo "uid $U: идёт через AdGuard"
W="-w '%{time_connect} %{time_appconnect} %{http_code} ssl=%{ssl_verify_result} rc=%{exitcode}'"
for k in 1 2 3; do for h in www.facebook.com b-graph.facebook.com graph.facebook.com static.xx.fbcdn.net; do a=$(ping -c1 -W2 $h | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'); [ -n "$a" ] || { echo "$h нет адреса"; continue; }
 R="--resolve $h:443:$a"; echo "adguard $h $a $(su $U -c "$C $R $W https://$h/" 2>&1)"; echo "мимо    $h $a $($M/bin/vtgid-arm64 3984 -c "$C $R $W https://$h/" 2>&1)"; done; done
