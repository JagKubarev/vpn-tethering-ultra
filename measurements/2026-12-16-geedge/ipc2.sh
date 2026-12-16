#!/system/bin/sh
# чем отличается «закрыт по адресу» от отказа сервера: rc и текст ошибки curl, TLS (имя-чужое) и HTTP :80 (Host чужой)
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; W=$(grep '^wan=' $M/status | cut -d= -f2); VG=$M/bin/vtgid-arm64
command -v curl; curl --version | head -1
for ip in ${IPS:-162.159.137.232 104.16.124.96 31.13.72.36 31.13.72.53 157.240.205.63}; do
  for sn in example.com nonexistent-zz9.invalid; do
    echo "$ip tls $sn: $($VG 3983 -c "curl -sSk -o /dev/null -m 5 --interface $W --resolve $sn:443:$ip -w '%{http_code} %{time_connect}' https://$sn/ 2>&1; echo \" rc=\$?\"" | tr '\n' ' ')"
  done
  echo "$ip http example: $($VG 3983 -c "curl -sS -o /dev/null -m 5 --interface $W -H 'Host: example.com' -w '%{http_code} %{time_connect}' http://$ip/ 2>&1; echo \" rc=\$?\"" | tr '\n' ' ')"
done
