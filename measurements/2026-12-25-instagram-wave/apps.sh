#!/system/bin/sh
# Кто из Meta молчит: Instagram, Facebook, WhatsApp (сайт, фото, сервер сообщений — wachat/) — через обход модуля (3996, правило nat держит igwatch.sh). ~10 с
# apps.sh — один круг; apps.sh watch секунд — ждать волну по keep.log и мерить каждые ~40 с, пока она идёт; журнал apps.log
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; L=/data/local/tmp
if [ "$1" = watch ]; then e=$(($(date +%s) + $2)); while [ $(date +%s) -lt $e ]; do
 case "$(grep -E "ВОЛНА (НАЧАЛО|КОНЕЦ)" $L/keep.log 2>/dev/null | tail -1)" in *НАЧАЛО*) sh $L/apps.sh >> $L/apps.log 2>&1; sleep 28 ;; esac; sleep 3; done; exit; fi
T=$L/apps.$$; mkdir $T; chmod 777 $T; trap 'rm -rf $T' EXIT; echo "НАЧАЛО-П $(date +%T)"; w=""
for n in 1 2 3; do
 for x in instagram:www.instagram.com:57.144.74.192 facebook:www.facebook.com:57.144.14.1 whatsapp_сайт:web.whatsapp.com:57.144.75.32 whatsapp_фото:media-hel3-1.cdn.whatsapp.net:31.13.72.53; do
  IFS=: read -r k h a <<Z
$x
Z
  ( o=$($V 3996 -c "curl -sk -o /dev/null -m 5 -w '%{http_code}' --resolve $h:443:$a https://$h/robots.txt"); [ "${o:-000}" != 000 ] && r=1 || r=0; echo "$k@$a $r $o" >> $T/r ) & w="$w $!"; done; done
$V 3996 -c "$L/wachat wa,split,ed,edsplit,rnd 57.144.75.33:443 57.144.75.33:5222" > $T/w 2>&1 & w="$w $!"
wait $w; awk '{ n[$1]++; o[$1]+=$2; e[$1]=e[$1]" "$3 } END { for (k in n) print "П", k, "ответили", o[k] "/" n[k], e[k] }' $T/r | sort; sed 's/^/П чат /' $T/w | sort; echo "КОНЕЦ-П $(date +%T)"
