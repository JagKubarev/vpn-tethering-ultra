# quiet.sh — 5 мин тишины, потом раз в минуту одна проба UDP 8443 к MASQUE и одна TCP к cloudflare; до открытия или 9 проб
M=/data/adb/modules/vpn-to-hotspot-usb; n=0; sleep 300
while [ $n -lt 9 ]; do u=$($M/bin/vtgid-arm64 3998 -c "$M/bin/curl -sSk --http3-only -m 3 -o /dev/null --resolve apteka.ru:8443:162.159.198.2 https://apteka.ru:8443/ 2>&1" </dev/null); case "$u" in *DRAIN*) u=жив;; *) u=молчит;; esac
t=$($M/bin/vtgid-arm64 3999 -c "curl -sk -o /dev/null --http1.1 -m 4 -w '%{http_code}' https://discord.com/" </dev/null); echo "$(date +%T) UDP8443=$u discord=$t"; [ $u = жив ] && [ $t = 200 ] && exit 0; n=$((n+1)); sleep 57; done
