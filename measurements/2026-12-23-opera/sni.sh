# Серверы Opera с разными именами в ClientHello: напрямую и через WARP. 407 — сервер жив. Группа 3997 — своя у Opera в модуле.
# sh vton.sh → строки: путь имя адрес код tcp_время tls_время код_curl
M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64
W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1); O=/data/local/tmp/vton.out; : > $O; chmod 666 $O
echo "$(date '+%H:%M:%S') сеть $W"
one() { # путь имя адрес интерфейс
  if [ "$2" = - ]; then P="-x https://$3:443"; else P="-x https://$2:443 --resolve $2:443:$3"; fi
  r=$($VG 3997 -c "curl -s -k -o /dev/null -m 6 --connect-timeout 4 --interface $4 $P --proxy-insecure -w '%{http_connect} %{time_connect} %{time_appconnect} %{exitcode} %{remote_ip}' https://www.example.com/" 2>/dev/null); echo "$1 $2 $3 $r" >> $O; }
for a in 77.111.244.37 77.111.244.47 77.111.245.15 77.111.246.40 77.111.247.34 77.111.247.42 77.111.244.5; do
  for s in - example.com ya.ru vk.com gosuslugi.ru www.google.com eu0.sec-tunnel.com; do one прямо $s $a $W & done; wait
  for s in - example.com eu0.sec-tunnel.com; do one warp $s $a warp0 & done; wait
done
for i in 1 2 3; do one контроль-CF example.com 104.16.123.96 $W; done
echo "$(date '+%H:%M:%S') конец"; cat $O
