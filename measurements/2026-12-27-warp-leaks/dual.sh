#!/system/bin/sh
# dual.sh СЕКУНД — телефон с включёнными Wi-Fi и мобильной сетью: сколько байт идёт по каждой и чьи соединения
O=/data/local/tmp/dual; rm -rf $O; mkdir -p $O; e=$(($(date +%s) + $1))
echo "настройки:"; for t in global system secure; do settings list $t 2>/dev/null | grep -iE 'sla|dual_?(sta|wifi|chan)|link_?turbo|wifi_assist|smart_?(net|link|band)|mobile_data_always|network_acc|dual_data' | cut -c1-120 | sed "s/^/ $t /"; done
echo "цепочки производителя:"; iptables -w 5 -t mangle -S | grep -iE 'sla|nwmgr' | head -12; iptables -w 5 -t nat -S | grep -iE 'sla' | head; ip rule | grep -E 'fwmark' | grep -vE '^(29|16000|17|18|19|20|23|25|10000|11000|15040|22040)' | head
echo "сети:"; dumpsys connectivity 2>/dev/null | grep -E 'NetworkAgentInfo\{' | sed -nE 's/.*network\{([0-9]+)\}.*ni\{([A-Z_ ]*).*/ \1 \2/p' | sort -u | head
b() { sed -nE 's/^ *(wlan0|rmnet_data[0-9]+): *([0-9]+) +[0-9]+ +[0-9]+ +[0-9]+ +[0-9]+ +[0-9]+ +[0-9]+ +[0-9]+ +([0-9]+).*/\1 \2 \3/p' /proc/net/dev | tr '\n' ' '; }
while [ $(date +%s) -lt $e ]; do echo "$(date +%s) $(b)" >> $O/dev; ss -tunepH state established 2>/dev/null | sed -nE 's/^([a-z]+).* ([^ ]+):[0-9]+ +([^ ]+):([0-9]+) .*uid:([0-9]+).*/\1 \2 \4 \5/p' >> $O/ss; sleep 1; done
echo "байт за время (интерфейс, принято, отдано):"; awk 'NR==1{for(i=2;i<=NF;i+=3){a[$i]=$(i+1);c[$i]=$(i+2)}} {for(i=2;i<=NF;i+=3){x[$i]=$(i+1);y[$i]=$(i+2)}} END{for(k in x) print " " k, x[k]-a[k], y[k]-c[k]}' $O/dev
echo "по секундам, КБ принято+отдано:"; awk '{s=""; for(i=2;i<=NF;i+=3){v=$(i+1)+$(i+2); if(p[$i]!="") s=s " " $i "=" int((v-p[$i])/1024); p[$i]=v} if(NR>1) print " " NR-1 ":" s}' $O/dev
W=$(ip -4 addr show wlan0 | sed -n 's/.*inet \([0-9.]*\).*/\1/p'); R=$(ip -4 addr | awk '/rmnet_data/{f=1} /inet /{if(f){split($2,q,"/");print q[1]} f=0}' | tr '\n' ' ')
echo "соединения приложений по адресу-источнику (сеть uid, сколько раз видели):"; sed 's/::ffff://; s/[][]//g' $O/ss | awk -v w="$W" -v r=" $R" '{n=($2==w)?"wifi":(index(r," " $2 " ")?"моб":"прочее"); c[n " uid" $4 " " $1 ":" $3]++} END{for(k in c) print " " c[k], k}' | sort -rn | grep -v прочее | head -30
