#!/system/bin/sh
# WhatsApp в волну: ждёт волну в swap.log, раз в секунду — соединения приложения (адрес:порт, принято), раз в ~10 с — первое сообщение чата по 5222 и TLS к
# 57.144.75.32 без подмены (группа 3981, через обход модуля). Содержимое не пишется. wawave.sh СЕК; журнал wawave.log
cd /data/local/tmp; V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; e=$(($(date +%s)+$1)); H=web.whatsapp.com
last() { grep -E "ВОЛНА (НАЧАЛО|КОНЕЦ)" swap.log | tail -1 | grep -c НАЧАЛО; }
snap() { ss -tnie 2>/dev/null | awk '/^[A-Z]/{h=$0; next} {print h, $0}' | grep "uid:10644" | awk '$5 !~ /127\.0\.0\.1/{r="принято 0"; for(i=1;i<=NF;i++)if($i~/^bytes_received:/)r="принято " substr($i,16); sub(/.*:ffff:/,"",$5); sub(/\]/,"",$5); split($4,q,":"); print $5, "с порта", q[length(q)], $1, r}' | sort; }
while [ $(date +%s) -lt $e ]; do [ "$(last)" = 1 ] || { sleep 1; snap > wa.prev; continue; }
 echo "$(date +%T) ВОЛНА, до неё было: $(tr '\n' ';' < wa.prev)"; k=0; : > wa.old
 while [ "$(last)" = 1 ]; do [ $((k%10)) = 0 ] && ( x=$($V 3981 -c "/data/local/tmp/wachat wa 57.144.75.33:5222" | tr '\n' ' '); y=$($V 3981 -c "curl -sk -o /dev/null -m 5 --resolve $H:443:57.144.75.32 -w %{http_code} https://$H/"); echo "$(date +%T) проба: чат 5222 — $x; TLS 443 — $y" ) &
  k=$((k+1)); snap > wa.new; cmp -s wa.new wa.old || { grep -vxFf wa.old wa.new | sed "s/^/$(date +%T) /"; mv wa.new wa.old; }; sleep 1; done; wait; echo "$(date +%T) КОНЕЦ"; done
rm -f wa.old wa.new wa.prev
