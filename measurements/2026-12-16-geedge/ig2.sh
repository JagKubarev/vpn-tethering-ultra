#!/system/bin/sh
# 157.240.205.63 по кругу: i.instagram.com через v6 ловушки (группа 3985), TLS с именем example.com мимо обхода (3983),
# TCP; контроль — 57.144.74.192 через v6. Пишем локальный порт (прилипание к 5-кортежу?). mc.sh должен идти.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64; CA=/apex/com.android.conscrypt/cacerts
W=$(grep '^wan=' $M/status | cut -d= -f2); N=${N:-20}; IPS=${IPS:-"157.240.205.63 57.144.74.192"}
c() { $VG $1 -c "curl -s${4:+k} -o /dev/null -m 6 --interface ${W} --capath $CA --resolve $2:443:$3 -w '%{http_code} %{time_connect} %{time_appconnect} %{local_port}' https://$2/" 2>/dev/null; }
k=1
while [ $k -le $N ]; do
  for ip in $IPS; do
    echo "$(date +%T) $k $ip имя: $(c 3985 i.instagram.com $ip) | example: $(c 3983 example.com $ip k)$([ -n "$WARP" ] && echo " | WARP example: $(W=warp0 c 3983 example.com $ip k)")"
  done
  sleep 2; k=$((k + 1))
done
