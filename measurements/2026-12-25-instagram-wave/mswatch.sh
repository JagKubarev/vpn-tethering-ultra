#!/system/bin/sh
# Проверка META_SWAP в модуле: пока vtswap пишет «wave» — раз в ~8 с по 8 адресам Meta новое соединение как у приложения (группа 3966: через SNAT
# модуля) и рядом без подмены (группа 3985: её vtswap не трогает); вне волны — то же раз в 2 мин; отдельно — три сервера картинок, которых нет в запасе (только в волну, иначе vtswap взял бы их в запас). mswatch.sh СЕК; журнал mswatch.log
cd /data/local/tmp; M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; I="iptables -w 5 -t nat"; e=$(($(date +%s)+$1)); F=vpn_tether_mswap.state
trap 'for g in 3966 3985; do $I -D OUTPUT -m owner --uid-owner 0 --gid-owner $g -j RETURN; done 2>/dev/null; rm -f msw.o' EXIT; trap 'exit 1' INT TERM HUP
for g in 3966 3985; do $I -I OUTPUT -m owner --uid-owner 0 --gid-owner $g -j RETURN; done
one() { r=$($V $1 -c "curl -sk -o /dev/null -m 6 --resolve $3:443:$4 -w '%{http_code}' https://$3/favicon.ico"); set -- "$2" "$4" $r; x=нет; [ "$3" != 000 ] && x=да; echo "$1 $2 $x" >> msw.o; }
l=0; while [ $(date +%s) -lt $e ]; do st=$(cut -d' ' -f1 $F 2>/dev/null); n=$(date +%s)
 if [ "$st" != wave ] && [ $((n-l)) -lt 120 ]; then sleep 2; continue; fi; l=$n; : > msw.o
 for x in "scontent-hel3-1.cdninstagram.com 57.144.74.192" "scontent-hel3-1.cdninstagram.com 157.240.205.63" "scontent-hel3-1.cdninstagram.com 31.13.72.53" "scontent-hel3-1.xx.fbcdn.net 157.240.205.11" "mmg.whatsapp.net 57.144.223.32" "web.whatsapp.com 57.144.75.32" "b-graph.facebook.com 57.144.244.141" "www.facebook.com 57.144.74.1"; do set -- $x; one 3966 подмена $1 $2 & one 3985 без $1 $2 & done
 [ "$st" = wave ] && for a in 57.144.222.192 57.144.154.192 157.240.30.63; do one 3966 внезапаса scontent-hel3-1.cdninstagram.com $a & one 3985 внебез scontent-hel3-1.cdninstagram.com $a & done; wait
 echo "$(date +%T) $st $(awk '{n[$1]++; if($3=="да")k[$1]++; else if($1!="без"&&$1!="внебез")b=b" "$1":"$2} END{printf "подмена %d/%d без %d/%d | серверы картинок вне запаса: подмена %d/%d без %d/%d |%s",k["подмена"],n["подмена"],k["без"],n["без"],k["внезапаса"],n["внезапаса"],k["внебез"],n["внебез"],b}' msw.o)" >> mswatch.log; sleep 4; done
