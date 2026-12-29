M=/data/adb/modules/vpn-to-hotspot-usb; n=0
q() { x=$($M/bin/vtgid-arm64 3998 -c "$M/bin/curl -sSk --http3-only -m 3 -o /dev/null --resolve apteka.ru:$1:$2 https://apteka.ru:$1/ 2>&1" </dev/null); case "$x" in *DRAIN*) echo "$2:$1 жив";; *) echo "$2:$1 молчит";; esac; }
c() { $M/bin/vtgid-arm64 $1 -c "curl -sSk -o /dev/null --http1.1 -m 4 -w '%{http_code}/%{time_total} ' https://$2/ 2>&1" </dev/null | tr '\n' ' ' | cut -c1-90; }
echo "# порты"; for p in 443 4443 8443 500 1701 4500 8095; do q $p 162.159.198.2 & done; q 443 162.159.198.1 & q 443 104.16.123.96 & q 1701 162.159.198.1 & wait
while [ $n -lt 4 ]; do echo "$(date +%T) $(q 8443 162.159.198.2) $(q 443 162.159.198.2) | discord через модуль $(c 3999 discord.com) | cloudflare без обхода $(c 3998 www.cloudflare.com)"; n=$((n+1)); sleep 6; done
