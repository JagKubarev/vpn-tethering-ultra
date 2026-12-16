#!/system/bin/sh
# имена Меты через DoH 8.8.8.8: с ECS 185.15.56.0/24 (как dnsproxy модуля) и без
[ "$(id -u)" = 0 ] || exit 1
CA=/apex/com.android.conscrypt/cacerts
for h in ${H:-www.instagram.com i.instagram.com scontent.cdninstagram.com www.facebook.com}; do
  for e in 185.15.56.0/24 ""; do
    u="https://8.8.8.8/resolve?name=$h&type=A"; [ -n "$e" ] && u="$u&edns_client_subnet=$e"
    echo "$h ecs=${e:-нет}: $(curl -s -m 6 --capath $CA -H accept:application/dns-json "$u" | grep -oE '"data":"[0-9.]+"' | grep -oE '[0-9.]+' | tr '\n' ' ')"
  done
done
