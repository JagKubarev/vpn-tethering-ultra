#!/system/bin/sh
# Рядом с igwatch.sh: по одному постоянному соединению TCP и QUIC к трём адресам Meta, запрос раз в 5 с. Видно, убивает ли волна установленные соединения
# и с какого адреса начинается. Строка: D время вид адрес новых_соединений ошибка секунд. iglong.sh [запросов]; журнал — /data/local/tmp/iglong.log
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; O="-m owner --uid-owner 0 --gid-owner 3981"; H=scontent-hel3-1.cdninstagram.com; L=/data/local/tmp/iglong.log
l() { $I -t nat $1 OUTPUT $O -j RETURN; $I $1 OUTPUT $O -p udp --dport 443 -j ACCEPT; }
trap 'l -D 2>/dev/null; echo "СТОП $(date +%T)" >> $L' EXIT; trap 'exit 1' INT TERM HUP; l -I; echo "СТАРТ $(date '+%d.%m %T')" >> $L
for a in 31.13.72.53 157.240.205.63 57.144.74.192; do for v in tcp quic; do [ $v = quic ] && x=--http3-only || x=""
 $M/bin/vtgid-arm64 3981 -c "$M/bin/curl -sk $x -m 4 --rate 12/m -o /dev/null --resolve $H:443:$a -w '%{stderr}%{num_connects} %{exitcode} %{time_total}\n' 'https://$H/favicon.ico?[1-${1:-2000}]'" 2>&1 >/dev/null | while read z; do echo "D $(date +%T) $v $a $z" >> $L; done & done; done; wait
