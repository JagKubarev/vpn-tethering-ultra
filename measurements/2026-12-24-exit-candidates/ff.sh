#!/system/bin/sh
# Стенд: серверы Firefox VPN (имя *.m1.fastly-masque.net) на чужих адресах Fastly, с проверкой сертификата
V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; G=3970; W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1); O=/data/local/tmp/vt_fo; : > $O
R="OUTPUT -m owner --gid-owner $G -j RETURN"; iptables -t nat -I $R; trap 'iptables -t nat -D $R; rm -f $O' EXIT
q() { r=$($V $G -c "curl -s -o /dev/null -m 6 --interface $1 --resolve $2:$4:$3 -w '%{time_appconnect} %{http_code} rc=%{exitcode}' https://$2:$4/"); t=$($V $G -c "curl -s -o /dev/null -m 3 --interface $1 -w '%{time_connect}' http://$3:$4/"); echo "$5 $3:$4 $(echo $t | awk '{print ($1>0?"tcp":"нет-tcp")}') $(echo $r | awk '{print ($1>0?"TLS+сертификат":"нет-TLS"),$2,$3}')" >> $O; }
H=muc139.m1.fastly-masque.net
for i in $W warp0; do n=напрямую; [ $i = warp0 ] && n=WARP
 for a in 23.235.42.8 23.235.42.41 23.235.42.77 23.235.42.200 23.235.42.254 23.235.41.8 23.235.43.8 23.235.33.8 140.248.125.161 140.248.42.8 151.101.1.6 151.101.66.8 199.232.42.8 146.75.42.8 157.52.75.8 167.82.42.8; do q $i $H $a 2499 $n & done
 for a in 23.235.42.8 151.101.1.6 140.248.125.161; do q $i $H $a 443 $n & done; q $i proxy.g2.fastly-masque.net 140.248.125.161 2498 "$n-google" & wait; done
sort $O
for h in microsoft.pat-issuer.cloudflare.com login.live.com login.microsoftonline.com; do echo "$h: $($V $G -c "curl -4 -s -o /dev/null -m 6 --interface $W -w '%{http_code} rc=%{exitcode}' https://$h/")"; done
