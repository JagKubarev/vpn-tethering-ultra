#!/system/bin/sh
# точная копия классификации сторожа 16.12 (scan.sh, «закрыт по адресу»), группа 3983 мимо обхода
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; WAN=$(grep '^wan=' $M/status | cut -d= -f2)
for _ip in ${IPS:-162.159.137.232 104.16.124.96 31.13.72.36 31.13.72.53 157.240.205.63 198.51.100.1 77.88.55.242}; do
  _x=$($M/bin/vtgid-arm64 3983 -c "curl -sSk -o /dev/null -m 5 --interface $WAN --resolve example.com:443:$_ip https://example.com/ 2>&1; echo \" rc=\$?\"")
  case "$_x" in *" rc=28"|*"reset by peer"*) v=ЗАКРЫТ ;; *) v=жив ;; esac
  echo "$_ip: $v ($(echo "$_x" | tr '\n' ' ' | cut -c1-90))"
done
