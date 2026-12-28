# путь через модуль: группа 3999, порт вне стенда; по 6 попыток
V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; O=/data/local/tmp/un/mp.o; : > $O; w=""
for a in 142.251.152.119 142.251.151.119 142.251.153.119; do for h in www.google.com i.ytimg.com www.youtube.com; do ( for i in 1 2 3 4 5 6; do echo "$a $h $($V 3999 -c "curl -s -k -o /dev/null -m 5 --resolve $h:443:$a -w '%{http_code} %{time_total}' https://$h/generate_204" </dev/null)" >> $O; done ) & w="$w $!"; sleep 0.1; done; done; wait $w; sort $O
