# tn.sh ИНТЕРФЕЙС АДРЕС ФАЙЛ_ИМЁН — TCP: чужой сервер (mirror.yandex.ru) с именем из списка в настоящем ClientHello, мимо обхода (группа 3998): проходит ли и скорость
cd /data/local/tmp/wln; M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64; W=$1
R="OUTPUT -p tcp -m owner --uid-owner 0 --gid-owner 3998 -m comment --comment wln$$ -j RETURN"   # мимо AdGuard; у модуля правила с таким текстом нет
trap 'iptables -w 5 -t nat -D $R; exit' EXIT INT TERM HUP
iptables -w 5 -t nat -I $R
while read -r n; do
  o=$($VG 3998 -c "/system/bin/curl -sk -m 4 --interface $W --http1.1 -r 0-5999999 -H 'Host: mirror.yandex.ru' --resolve $n:443:$2 -o /dev/null -w '%{http_code}|%{time_connect}|%{time_appconnect}|%{size_download}|%{speed_download}' https://$n/debian/dists/stable/main/Contents-amd64.gz" </dev/null 2>/dev/null)
  echo "$(date +%T)|$n|$o" | awk -F'|' '{printf "%s|%s|%s|tcp %.2f|tls %.2f|%.1f МБ|%.1f Мбит/с\n",$1,$2,$3,$4,$5,$6/1e6,$7*8/1e6}'
done < $3
