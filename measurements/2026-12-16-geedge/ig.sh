#!/system/bin/sh
# i.instagram.com / scontent на разных адресах через v6 ловушки (группа 3985, mc.sh должен идти); ECS разных подсетей
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64; CA=/apex/com.android.conscrypt/cacerts
W=$(grep '^wan=' $M/status | cut -d= -f2)
for e in 185.15.56.0/24 91.198.174.0/24 5.255.255.0/24 2.56.0.0/24 ""; do
  u="https://8.8.8.8/resolve?name=i.instagram.com&type=A"; [ -n "$e" ] && u="$u&edns_client_subnet=$e"
  ip=$(curl -s -m 6 --capath $CA -H accept:application/dns-json "$u" | grep -oE '"data":"[0-9.]+"' | grep -oE '[0-9.]+' | head -1)
  [ -n "$ip" ] || { echo "ecs ${e:-нет}: нет ответа"; continue; }
  r=$($VG 3985 -c "curl -s -o /dev/null -m 6 --interface $W --capath $CA --resolve i.instagram.com:443:$ip -w '%{http_code} %{time_appconnect}' https://i.instagram.com/" 2>/dev/null)
  echo "ecs ${e:-нет}: i.instagram.com -> $ip: $r"
done
