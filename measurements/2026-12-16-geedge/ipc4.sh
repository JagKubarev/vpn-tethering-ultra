#!/system/bin/sh
# ревью 16.12: проба сторожа «закрыт по адресу» на всех сайтах проверки вне фаз — ложных «ЗАКРЫТ» быть не должно
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; WAN=$(grep '^wan=' $M/status | cut -d= -f2); CA=/apex/com.android.conscrypt/cacerts
for h in ${SITES:-www.youtube.com i.ytimg.com youtubei.googleapis.com discord.com gateway.discord.gg x.com www.facebook.com rutracker.org www.linkedin.com ya.ru www.google.com medium.com www.patreon.com meduza.io}; do
  case $h in *facebook.com|*instagram.com) e="&edns_client_subnet=185.15.56.0/24" ;; *) e="" ;; esac
  ip=$(curl -s -m 6 --capath $CA -H accept:application/dns-json "https://1.1.1.1/dns-query?name=$h&type=A$e" | grep -oE '"data":"[0-9.]+"' | grep -oE '[0-9.]+' | head -1)
  [ -n "$ip" ] || { echo "$h: нет адреса"; continue; }
  _x=$($M/bin/vtgid-arm64 3983 -c "curl -sSk -o /dev/null -m 5 --interface $WAN --resolve example.com:443:$ip https://example.com/ 2>&1; echo \" rc=\$?\"")
  case "$_x" in *" rc=28"|*"reset by peer"*) v=ЗАКРЫТ ;; *) v=жив ;; esac
  echo "$h $ip: $v ($(echo "$_x" | tr '\n' ' ' | cut -c1-100))"
done
