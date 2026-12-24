#!/system/bin/sh
# Прогон стенда Play с записью: sh run.sh ИМЯ МАКС_СЕК пакеты…  Пишет $D/ИМЯ.pcap (заголовки TCP/UDP 443 на WAN), .ss (раз в 1 с), .out
D=/data/local/tmp/plb; n=$1; shift; M=/data/adb/modules/vpn-to-hotspot-usb; W=$(grep '^wan=' $M/status | cut -d= -f2)
trap 'kill $T $S 2>/dev/null' EXIT
tcpdump -i $W -s 100 -w $D/$n.pcap 'port 443' >/dev/null 2>&1 & T=$!
( while :; do echo "T $(date +%s)"; ss -tnie state established 2>/dev/null | grep -A1 'uid:10134' | grep -vE '^--|127.0.0.1'; sleep 1; done ) > $D/$n.ss & S=$!
echo "начало $(date +%s) $W $(grep -E '^yt_ramp=' $M/status)" > $D/$n.out
sh /data/local/tmp/pl.sh "$@" >> $D/$n.out 2>&1; echo "конец $(date +%s)" >> $D/$n.out; input keyevent HOME
