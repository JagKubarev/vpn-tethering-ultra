M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/vtmf; cd $T; mv $T/names/*.bin $T/; chmod 644 *.bin
ext() { $M/bin/vtgid-arm64 3991 -c "curl -s -k -m 5 https://1.1.1.1/cdn-cgi/trace" | sed -n 's/^ip=//p'; }
echo "адрес $(ext)"; n=1
for r in $(seq 1 ${1:-4}); do for b in ya ozon mail.ru www.gosuslugi.ru www.bing.com www.apple.com wildberries.ru vk.com google none; do
 n=$((n%8+1)); k=1; [ $b = none ] && k=0; [ $b = none ] && f=google || f=$b
 sed -e "s/3999 1000 3003,3999/3991 1000 3003,3991/" -e "s#\$B/g.bin#\$B/$f.bin#" f.sh > fn.sh; echo "$b $(sh fn.sh DE 8443 $n $k </dev/null 2>/dev/null)"
done; done; echo "адрес $(ext)"; echo КОНЕЦ
