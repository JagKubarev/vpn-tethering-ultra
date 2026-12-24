#!/system/bin/sh
# Кто выдал сертификат Facebook: через AdGuard (uid приложения) и мимо него (3984). sh fbcert.sh UID
M=/data/adb/modules/vpn-to-hotspot-usb; U=$1; B=/data/local/tmp/fbcurl; cp $M/bin/curl $B; chmod 755 $B; trap 'rm -f $B' EXIT
for h in www.facebook.com b-graph.facebook.com graph.facebook.com static.xx.fbcdn.net gateway.facebook.com; do a=$(ping -c1 -W2 $h | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p')
 c="$B -sk -o /dev/null -m 5 --resolve $h:443:$a -w '%{certs}' https://$h/"
 echo "adguard $h | $(su $U -c "$c" | grep -m1 '^Issuer')"; echo "мимо    $h | $($M/bin/vtgid-arm64 3984 -c "$c" | grep -m1 '^Issuer')"; done
