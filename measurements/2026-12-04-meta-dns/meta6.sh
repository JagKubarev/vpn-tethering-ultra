BB=/data/adb/ksu/bin/busybox
DNS="10.104.241.74 77.88.8.8 8.8.8.8 1.1.1.1 9.9.9.9 94.140.14.14"
echo "DNS оператора: $DNS"
for d in $DNS; do
  for h in instagram.com www.facebook.com web.whatsapp.com rutracker.org; do
    o=$(su -g 3994 -c "$BB timeout 6 $BB nslookup $h $d" 2>&1)
    r=$(echo "$o" | sed -n '/^Name:/,$p' | grep -oE 'Address [0-9]+: [0-9.]+( |$)' | awk '{print $3}' | head -2 | tr '\n' ' ')
    [ -n "$r" ] || r="ОШИБКА: $(echo "$o" | tail -1 | cut -c1-80)"
    echo "  $d $h -> $r"
  done
done
