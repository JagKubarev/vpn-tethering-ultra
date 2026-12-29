M=/data/adb/modules/vpn-to-hotspot-usb; n=0
c() { $M/bin/vtgid-arm64 $1 -c "curl -sSk -o /dev/null --http1.1 -m 4 -w ' %{http_code}/%{time_appconnect}' https://$2/ 2>&1" </dev/null | tr '\n' ' ' | cut -c1-110; }
while [ $n -lt 5 ]; do echo "$(date +%T) модуль discord:$(c 3999 discord.com) | модуль cloudflare:$(c 3999 www.cloudflare.com) | голый cloudflare:$(c 3998 www.cloudflare.com)"; n=$((n+1)); sleep 15; done
