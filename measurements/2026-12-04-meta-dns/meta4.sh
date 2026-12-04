# Холодный старт: свой «Мета»-dnsproxy :5399 (те же аргументы) и свой «основной» :5398, который шлёт имена Меты в :5399
B=/data/adb/modules/vpn-to-hotspot-usb/bin/dnsproxy-arm64
BB=/data/adb/ksu/bin/busybox
D=/data/local/tmp/vtsim
MA="-l 127.0.0.1 -p 5399 --edns --edns-addr=185.15.56.0 --timeout=3s --refuse-any -u https://dns.google/dns-query -f https://cloudflare-dns.com/dns-query -f https://dns.quad9.net/dns-query -f https://dns.adguard-dns.com/dns-query -f https://doh.libredns.gr/dns-query -b 77.88.8.8:53 -b 1.1.1.1:53 -b 8.8.8.8:53 -b https://1.1.1.1/dns-query -b https://8.8.8.8/dns-query -b https://8.8.4.4/dns-query"
echo "аргументы: $MA"
echo "[/instagram.com/facebook.com/fbcdn.net/cdninstagram.com/whatsapp.com/whatsapp.net/]127.0.0.1:5399" > $D/ups98
q() { local t0 t1 o; t0=$(date +%s%N); o=$($BB timeout 10 $BB nslookup "$2" "127.0.0.1:$1" 2>&1); t1=$(date +%s%N)
      r=$(echo "$o" | sed -n '/^Name:/,$p' | grep -oE 'Address [0-9]+: [0-9.]+( |$)' | awk '{print $3}' | head -1)
      [ -n "$r" ] || r="ОШИБКА: $(echo "$o" | tail -1 | cut -c1-70)"
      echo "  $1 $2 $(( (t1 - t0) / 1000000 )) мс $r"; }
for k in 1 2 3; do
    pkill -f "dnsproxy-arm64 -l 127.0.0.1 -p 539[89]"; sleep 1
    su -g 3999 -c "SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts $B $MA > $D/m99.log 2>&1 &"
    su -g 3999 -c "SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts $B -l 127.0.0.1 -p 5398 --cache --timeout=3s --refuse-any -u https://dns.google/dns-query -u $D/ups98 -b 77.88.8.8:53 -b 1.1.1.1:53 > $D/m98.log 2>&1 &"
    sleep 0.5
    echo "== холодный старт $k $(date +%T)"
    q 5398 instagram.com; q 5398 www.facebook.com; q 5398 i.instagram.com; q 5399 web.whatsapp.com; q 5398 static.cdninstagram.com
done
pkill -f "dnsproxy-arm64 -l 127.0.0.1 -p 539[89]"
echo "== ошибки своего Мета:"; grep -c ERROR $D/m99.log; grep ERROR $D/m99.log | grep -v "context canceled" | cut -c1-200 | head -5
