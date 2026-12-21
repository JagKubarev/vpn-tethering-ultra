#!/system/bin/sh
[ "$(id -u)" = 0 ] || exit 1
# 21.12: «Сравнить все гео-DoH» 3 круга, на каждом сервере одновременно напрямую (как WebUI) и через WARP
# (копия webctl от группы 3985, её трафик — меткой 0x20200000 в таблицу WARP 3996, мимо своего сервера)
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/geovar; O=$D/geovar.txt; W=$D/webctl_warp.sh
MK="-m owner --gid-owner 3985 -j MARK --set-xmark 0x20200000/0x20200000"
clean() {
    iptables -w 2 -t mangle -D OUTPUT $MK 2>/dev/null
    iptables -w 2 -t nat -D OUTPUT -m owner --gid-owner 3985 -j RETURN 2>/dev/null
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
iptables -w 2 -t nat -I OUTPUT 1 -m owner --gid-owner 3985 -j RETURN
iptables -w 2 -t mangle -I OUTPUT 1 $MK
: > $O
x=$(su 0 -g 3985 -c "curl -s -m 8 https://1.1.1.1/cdn-cgi/trace" | grep -E '^(colo|warp)=' | tr '\n' ' ')
echo "WARP-проверка: $x" >> $O
L=$(sed -n 's/^DNS_GEO_UPSTREAMS=//p' /data/adb/vpn_tether.conf | tr -d '"' | tail -1)
[ -n "$L" ] || L=$(sed -n 's/^DNS_GEO_UPSTREAMS="\(.*\)"$/\1/p' $M/service.sh)
for k in 1 2 3; do
    for u in $L; do
        h=$(echo "$u" | sed -E 's#^https://([^/:]+).*#\1#')
        ( timeout 120 /system/bin/sh $M/webctl.sh geocheck "$u" > $D/d.out 2>&1; echo "rc $?" >> $D/d.out ) &
        p1=$!
        ( timeout 120 /system/bin/sh $W geocheck "$u" > $D/w.out 2>&1; echo "rc $?" >> $D/w.out ) &
        p2=$!
        s=$(date +%s); wait $p1 $p2
        for m in d w; do grep -E '^(R |ERR|rc )' $D/$m.out | while IFS= read -r l; do echo "$k $h $m $l"; done >> $O; done
        echo "$k $h T $(( $(date +%s) - s ))" >> $O
    done
done
echo "готово $(date +%T)" >> $O
