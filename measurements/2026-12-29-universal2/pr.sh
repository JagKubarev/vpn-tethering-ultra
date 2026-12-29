# pr.sh РАЗ ПАУЗА — раз в ПАУЗА с: discord через модуль, открытый сайт Cloudflare и ya.ru мимо обхода
M=/data/adb/modules/vpn-to-hotspot-usb; n=0
c() { $M/bin/vtgid-arm64 $1 -c "curl -sk -o /dev/null --http1.1 -m 4 -w '%{http_code}/%{time_total}' https://$2/" </dev/null; }
while [ $n -lt $1 ]; do echo "$(date +%T) discord=$(c 3999 discord.com) cf-открытый=$(c 3998 www.cloudflare.com) ya=$(c 3998 ya.ru)"; n=$((n+1)); sleep $2; done
