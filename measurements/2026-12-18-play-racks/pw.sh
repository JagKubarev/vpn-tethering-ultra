#!/system/bin/sh
# Наблюдатель загрузок Play 18.12: раз в секунду сокеты com.android.vending (ss, TCP с bytes_received) и записи
# conntrack UDP 443 (QUIC, счётчики). Ничего не меняет. Стоп: kill $(cat /data/local/tmp/pw/pid), сам — через DUR.
[ "$(id -u)" = 0 ] || exit 1
D=/data/local/tmp/pw; DUR=${DUR:-1200}; mkdir -p $D; echo $$ > $D/pid
C=/data/adb/modules/vpn-to-hotspot-usb/bin/conntrack-arm64
end=$(( $(date +%s) + DUR ))
while [ "$(date +%s)" -lt $end ]; do
    echo "T $(date +%T)"
    ss -tuanpi 2>/dev/null | grep -A1 -E 'android.vending|ding:background|gle.android.gms' | grep -v '^--' | grep -vE '127.0.0.1|::1\]'
    $C -L -p udp --dport 443 2>/dev/null | grep -v 'src=127.' | awk '{print "U", $0}'
    sleep 1
done > $D/pw.txt
rm -f $D/pid
