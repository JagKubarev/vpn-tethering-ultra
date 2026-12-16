#!/system/bin/sh
# проба сторожа 16.12 «закрыт по адресу»: TLS к адресу с именем example.com мимо обхода (группа 3983 ловушки mc.sh)
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; W=$(grep '^wan=' $M/status | cut -d= -f2)
for ip in ${IPS:-162.159.137.232 31.13.72.36 31.13.72.53 157.240.205.63 77.88.55.242 198.51.100.1}; do
  echo "$ip: $($M/bin/vtgid-arm64 3983 -c "curl -sk -o /dev/null -m 5 --interface $W --resolve example.com:443:$ip -w '%{http_code}' https://example.com/ 2>/dev/null; echo \" \$?\"")"
done
