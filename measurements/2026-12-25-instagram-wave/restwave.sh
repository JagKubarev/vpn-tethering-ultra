#!/system/bin/sh
# Освежение портов при «погашенном» экране в настоящую волну: имитация «sleep», ждём волну (пробы без подмены молчат), ещё СЕК секунд, «включаем
# экран» и смотрим, через сколько появилась подмена и что проходит. Трафик освежения — счётчиками. restwave.sh ЖДАТЬ СЕК; журнал restwave.log
cd /data/local/tmp; exec > restwave.log 2>&1; M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; F=vpn_tether_mswap.state; e=$(($(date +%s)+$1)); X="-p tcp --sport 12000:13023 --dport 443"; Y="-p tcp --sport 443 --dport 12000:13023"
end() { rm -f $F.sim rw.*; iptables -w 5 -t mangle -D POSTROUTING $X; iptables -w 5 -t mangle -D PREROUTING $Y; iptables -w 5 -t nat -D OUTPUT -m owner --uid-owner 0 --gid-owner 3966 -j RETURN; }
trap end EXIT; trap 'exit 1' INT TERM; trap '' HUP; iptables -w 5 -t mangle -I POSTROUTING $X; iptables -w 5 -t mangle -I PREROUTING $Y; iptables -w 5 -t nat -I OUTPUT -m owner --uid-owner 0 --gid-owner 3966 -j RETURN
cnt() { iptables -w 5 -t mangle -nvxL POSTROUTING | awk '/spts:12000:13023/{print "отдано пакетов",$1,"байт",$2}'; iptables -w 5 -t mangle -nvxL PREROUTING | awk '/dpts:12000:13023/{print "принято пакетов",$1,"байт",$2}'; }
one() { [ "$($V $1 -c "curl -sk -o /dev/null -m 4 --resolve $2:443:$3 -w '%{http_code}' https://$2/favicon.ico")" != 000 ]; }
I=scontent-hel3-1.cdninstagram.com
echo sleep > $F.sim; sleep 45; iptables -w 5 -t mangle -Z POSTROUTING; iptables -w 5 -t mangle -Z PREROUTING; z=$(date +%s); echo "$(date +%T) сон, $(cat $F)"
wv() { one 3985 $I 57.144.74.192 || one 3985 $I 157.240.205.63 || one 3985 $I 31.13.72.53; }
while [ $(date +%s) -lt $e ]; do wv || { sleep 2; wv || break; }; sleep 5; done
[ $(date +%s) -lt $e ] || { echo "волны не было"; exit; }
echo "$(date +%T) ВОЛНА; за $((($(date +%s)-z)/60)) мин сна: $(cnt | tr '\n' ' ')"; sleep $2; tail -4 vpn_tether_mswap.log; rm -f $F.sim; t=$(date +%s); echo "$(date +%T) экран включён, в волне $2 с"
n=0; while [ "$(cut -d' ' -f1 $F)" != wave ] && [ $n -lt 40 ]; do sleep 1; n=$((n+1)); done; echo "$(date +%T) подмена через $(($(date +%s)-t)) с: $(cat $F)"
A=$(iptables -w 5 -t nat -S VPN_MSWAP | awk '/SNAT/{for(i=1;i<=NF;i++)if($i=="-d"){sub(/\/32/,"",$(i+1));print $(i+1)}}' | sort -u); iptables -w 5 -t nat -S VPN_MSWAP | grep -c SNAT
for r in 1 2 3 4 5 6; do [ "$(cut -d' ' -f1 $F)" = wave ] || break; : > rw.a; : > rw.b; for a in $A; do h=$I; [ $a = 157.240.205.11 ] && h=scontent-hel3-1.xx.fbcdn.net; ( one 3966 $h $a && echo $a >> rw.a ) & ( one 3985 $h $a && echo $a >> rw.b ) & done; wait
 echo "$(date +%T) подмена $(wc -l < rw.a) без $(wc -l < rw.b) из $(echo $A | wc -w)"; sleep 5; done; echo "$(date +%T) ГОТОВО"
