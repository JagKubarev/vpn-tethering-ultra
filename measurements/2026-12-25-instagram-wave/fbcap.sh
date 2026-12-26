#!/system/bin/sh
# Следующая волна: заголовки пакетов (96 Б) к серверам Facebook, до конца волны, на телефоне: fbcap.pcap. Один раз. fbcap.sh СЕК
cd /data/local/tmp; e=$(($(date +%s)+$1)); W=$(sed -n 's/^wan=//p' /data/adb/modules/vpn-to-hotspot-usb/status)
last() { grep -E "ВОЛНА (НАЧАЛО|КОНЕЦ)" swap.log | tail -1 | grep -c НАЧАЛО; }
while [ "$(last)" = 1 ]; do sleep 1; done
while [ $(date +%s) -lt $e ]; do [ "$(last)" = 1 ] || { sleep 1; continue; }
 timeout 330 tcpdump -ni $W -s 96 -c 200000 -w fbcap.pcap "host 157.240.205.11 or host 57.144.244.141 or host 31.13.72.12 or host 57.144.74.3" >/dev/null 2>&1; echo "$(date +%T) готово"; exit; done
