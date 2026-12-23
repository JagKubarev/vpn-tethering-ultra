# Видит ли забытый сервер соседей Opera, IPv6, себя — тогда годился бы первым звеном цепочки. И остальные живые адреса. sh dead5b.sh
# Логин анонимный, временный: лежит в файле, не печатается, удаляется. sh dead5.sh
M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64; D=/data/local/tmp; T=$D/vt5tmp; mkdir $T || exit 1; chmod 777 $T; trap "rm $T/*; rmdir $T" EXIT
W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1); CA=$(ls $D/vpn_*ca*.pem 2>/dev/null | head -1)
AP=$(ls /data/adb/vpn_tether_op_api* 2>/dev/null | head -1); U=$(sed -n 's/^OPERA_API_URL="\{0,1\}\([^" ]*\).*/\1/p' $M/lib/opera.sh $M/service.sh | head -1)
echo "$(date '+%H:%M:%S') сеть $W"
$VG 3997 -c "exec timeout 40 $M/bin/opera-proxy-arm64 -list-proxies -country EU -verbosity 50 -cafile $CA -api-address api2.sec-tunnel.com -api-proxy-parallel 24 -api-proxy-list-url $U ${AP:+-api-proxy-file $AP}" > $T/l 2>$T/e
grep -i '^Proxy-Authorization:' $T/l | tr -d '\r' > $T/h; chmod 644 $T/h
[ -s $T/h ] && echo "логин получен" || { echo "логина нет, строк $(wc -l < $T/l)"; cut -c1-12 $T/l | head -5; tail -n 2 $T/e | cut -c1-160; exit; }
t() { # адрес интерфейс url…
  r=$($VG 3997 -c "curl -s -k -o /dev/null -m 8 --interface $2 -x https://$1:443 --proxy-insecure --proxy-header @$T/h -w 'CONNECT %{http_connect}, сайт %{http_code}, %{time_total} с, код %{exitcode}' $3" 2>/dev/null); echo "$1 $2 $3: $r"; }
for i in 1 2; do for s in "77.111.244.5 $W" "77.111.244.5 warp0" "77.111.244.37 warp0"; do
  for u in https://www.example.com/ http://www.example.com/ https://1.1.1.1/ https://discord.com/; do t $s $u & done; wait; done; done
$VG 3997 -c "curl -v -s -k -m 8 --interface $W -x https://77.111.244.5:443 --proxy-insecure --proxy-header @$T/h https://www.example.com/ 2>&1" | grep -E '^< ' | cut -c1-140
echo "$(date '+%H:%M:%S') конец"
for a in 5 4 32 33 34; do
  for u in https://77.111.244.37/ https://77.111.244.6/ https://77.111.247.34/ https://127.0.0.1/ 'https://[2606:4700:4700::1111]/' http://77.111.244.37:443/ https://www.example.com/; do t 77.111.244.$a $W "'$u'" & done; wait; done
for u in https://77.111.244.37/ 'https://[2606:4700:4700::1111]/'; do t 77.111.247.34 warp0 "'$u'" & done; wait
echo 'Proxy-Authorization: Basic YTpi' > $T/h2; echo "неверный логин: $($VG 3997 -c "curl -s -k -o /dev/null -m 8 --interface $W -x https://77.111.244.5:443 --proxy-insecure --proxy-header @$T/h2 -w '%{http_connect}' https://www.example.com/")"
echo "$(date '+%H:%M:%S') конец"
