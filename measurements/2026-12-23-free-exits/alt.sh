# Запасные выходы вместо Opera: чьи серверы живы напрямую. Строки: сервис сервер порт путь | TCP TLS HTTP CONNECT код_curl адрес. sh alt.sh
D=/data/local/tmp/vtalt; M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64; W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1); : > $D/out; chmod 777 $D; chmod 666 $D/out
echo "$(date '+%H:%M:%S') сеть $W"
res() { case "$1" in *[a-z]*) $VG 3997 -c "curl -s -m 6 -H 'accept: application/dns-json' 'https://1.1.1.1/dns-query?name=$1&type=A'" 2>/dev/null | grep -oE '"data":"[0-9.]+"' | head -1 | tr -dc '0-9.' ;; *) echo $1;; esac; }
one() { ip=$(res $2); [ -n "$ip" ] || { echo "$1 $2 $3 - нет_DNS" >> $D/out; return; }
 for p in "прямо $W" "warp warp0"; do set -- $1 $2 $3 $p
  if [ $3 = 1194 ] || [ $3 = 9443 ] || [ $3 = 80 ]; then r=$($VG 3997 -c "curl -s -o /dev/null -m 6 --connect-timeout 5 --interface $5 -w '%{time_connect} - - %{exitcode}' telnet://$ip:$3 </dev/null" 2>/dev/null)
  else r=$($VG 3997 -c "curl -s -k -o /dev/null -m 8 --connect-timeout 5 --interface $5 -x https://$2:$3 --resolve $2:$3:$ip --proxy-insecure -w '%{time_connect} %{time_appconnect} %{http_connect} %{exitcode}' https://www.example.com/" 2>/dev/null); fi
  echo "$1 $2 $3 $4 $r $ip" >> $D/out; done; }
n=0; while read a b c; do one $a $b $c & n=$((n+1)); [ $((n % 25)) = 0 ] && wait; done < $D/lst; wait
for h in vpn.mozilla.org api.accounts.firefox.com firefox.settings.services.mozilla.com vpn-api.proton.me api.windscribe.com api.adguard.io client.hola.org api.black.riseup.net; do ( ip=$(res $h); r=$($VG 3997 -c "curl -s -o /dev/null -m 8 --interface $W --resolve $h:443:${ip:-0.0.0.0} -w '%{http_code} %{time_appconnect} %{exitcode}' https://$h/" 2>/dev/null); echo "API $h прямо $r $ip" >> $D/out ) & done; wait
echo "$(date '+%H:%M:%S') конец"; sort $D/out
