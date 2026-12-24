#!/system/bin/sh
# Запись соединений к Meta, пока человек пользуется Facebook: заголовки пакетов (200 Б), без содержимого. sh fbcap.sh СЕК
D=/data/local/tmp/fb; rm -rf $D; mkdir -p $D
timeout $1 tcpdump -i rmnet_data1 -U -s 200 -w $D/f.pcap '(tcp or udp) and (net 57.140.0.0/14 or net 57.144.0.0/14 or net 157.240.0.0/16 or net 31.13.0.0/16 or net 163.70.128.0/17 or net 185.60.216.0/22 or net 179.60.192.0/22 or net 102.132.96.0/20 or net 129.134.0.0/16)' >/dev/null 2>&1
