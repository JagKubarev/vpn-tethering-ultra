#!/system/bin/sh
# wk.sh СЕКУНД — на раздающем: что из назначенного в WARP вышло мимо туннеля. pcap со всех интерфейсов, состояние раз в ~0,4 с,
# пробы самого телефона от uid приложений WARP (T — мимо своего сервера, C — через него). Всё в /data/local/tmp/wk
M=/data/adb/modules/vpn-to-hotspot-usb; O=/data/local/tmp/wk; rm -rf $O; mkdir -p $O; e=$(($(date +%s) + $1))
own=$(ip rule | sed -n 's/^2970:.*to \([0-9.]*\) .*/\1/p' | head -n 1); u() { pm list packages -U $1 | sed 's/.*uid://' | head -n 1; }
T=$(u org.telegram.messenger.web); C=$(u com.picsart.studio)
tcpdump -ni any -tt -s 100 "ip and (net 149.154.160.0/20 or net 91.108.0.0/16 or net 185.70.42.0/24 or host 63.181.206.14 or host 143.198.248.7 or port 53${own:+ or host $own})" 2>$O/err | sed "s/${own:-нет}/СВОЙ/g" > $O/pcap.txt & D=$!
trap 'pkill -P $$ tcpdump; kill $D 2>/dev/null' EXIT; trap 'exit 1' INT TERM
p() { r=$(su $2 -c "curl -s -m 3 -o /dev/null -w %{http_code} http://143.198.248.7:$3/" 2>/dev/null); echo "$(date +%s.%N) $1 $r" >> $O/ph; }
( while [ $(date +%s) -lt $e ]; do p T $T 443 & p C $C 80 & sleep 1; done; wait ) &
while [ $(date +%s) -lt $e ]; do echo "$(date +%s.%N) $(grep -E "^(mode|warp|warp_chain|wan)=" $M/status | tr "\n" " ")запрет=$(ip rule | grep -cE '^(2978|2981):.*prohibit') w0=$(ls -d /sys/class/net/warp0 2>/dev/null | wc -l) w1=$(ls -d /sys/class/net/warp1 2>/dev/null | wc -l) метки=$(iptables -w 5 -t mangle -S PREROUTING | grep -c VPN_WARP_PRE)$(iptables -w 5 -t mangle -S OUTPUT | grep -c VPN_WARP_OUT) выход=$(ip route get 8.8.8.8 | sed -n 's/.*dev \([^ ]*\).*/\1/p')" >> $O/st; sleep 0.4; done
pkill -P $$ tcpdump; echo конец
