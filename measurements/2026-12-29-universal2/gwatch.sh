# gwatch.sh СЕКУНД — раз в 10 с по одному запросу к трём именам Google через модуль; молчат два из трёх — сразу стенд gs2 x gt1, до 3 раз
M=/data/adb/modules/vpn-to-hotspot-usb; cd /data/local/tmp/un || exit 1; end=$(($(date +%s)+$1)); c=0
trap 'sh fr.sh off 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
while [ $(date +%s) -lt $end ] && [ $c -lt 3 ]; do rm -f g.*
 for h in www.youtube.com www.googleapis.com i.ytimg.com; do $M/bin/vtgid-arm64 3999 -c "curl -4 -sk -o /dev/null -m 5 -w '%{http_code}\n' https://$h/generate_204" </dev/null > g.$h & done; wait
 b=$(grep -l 000 g.* | wc -l); [ $b -ge 2 ] || { sleep 10; continue; }
 c=$((c+1)); echo "== $(date +%T) молчат $b из 3"; sh fr.sh on >/dev/null; rm -f o; TM=4 GAP=0.1 sh uu.sh gs2 gt1 o 4; sh fr.sh off; cat o; echo "== $(date +%T) конец"
done
echo "== $(date +%T) сторож закончил, волн $c"
