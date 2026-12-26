#!/system/bin/sh
# Facebook в волну: сразу и раз в ~10 с — сайт и картинки Facebook через обход модуля без подмены портов (группа 3981, порты 17900–17999); соединения приложения.
# Один круг в покое — на старте. fbwave.sh СЕК; журнал fbwave.log
cd /data/local/tmp; V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; e=$(($(date +%s)+$1)); n=0
U=$(pm list packages -U com.facebook.katana | sed -n 's/^package:com.facebook.katana uid:\([0-9]*\).*/\1/p')
last() { grep -E "ВОЛНА (НАЧАЛО|КОНЕЦ)" swap.log | tail -1 | grep -c НАЧАЛО; }
round() { for x in "www.facebook.com 31.13.72.36" "m.facebook.com 57.144.74.1" "b-graph.facebook.com 31.13.72.36" "static.xx.fbcdn.net 31.13.72.12" "scontent.xx.fbcdn.net 57.144.74.128" "scontent-hel3-1.xx.fbcdn.net 157.240.205.11"; do
 set -- $x; n=$(((n+1)%100)); p=$((17900+n)); ( r=$($V 3981 -c "curl -s -o /dev/null -m 6 --local-port $p --resolve $1:443:$2 -w '%{http_code} TCP %{time_connect} TLS %{time_appconnect}' https://$1/"); echo "$(date +%T) $K $1 $2 $r" ) & done; wait; }
K=покой; round; w=0
while [ $(date +%s) -lt $e ]; do if [ "$(last)" = 1 ]; then [ $w = 0 ] && { w=1; echo "$(date +%T) ВОЛНА"; }; K=волна; round
 ss -tnie 2>/dev/null | awk '/^[A-Z]/{h=$0; next} {print h, $0}' | grep "uid:$U" | awk '{r="принято 0"; for(i=1;i<=NF;i++)if($i~/^bytes_received:/)r="принято " substr($i,16); print $1,$5,r}' | grep -v 127.0.0.1 | sort | sed "s/^/$(date +%T) приложение /"; sleep 4
 else [ $w = 1 ] && { w=0; K=после; echo "$(date +%T) КОНЕЦ"; round; }; sleep 1; fi; done
