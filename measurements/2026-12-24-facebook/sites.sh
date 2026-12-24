#!/system/bin/sh
# Обычные сайты через curl: старый и новый nfqws2 (стенд как в reasm.sh). sh sites.sh КРУГОВ
Z=/data/local/tmp/rz; cd $Z || exit 1; I="iptables -w 3 -t mangle"; M=/data/adb/modules/vpn-to-hotspot-usb; O=$Z/o; rm -rf $O; mkdir $O; PS=; KR=$1
VG=$(ls $M/bin/vtgid-arm*)   # на старых телефонах — под busybox sh (ASH_STANDALONE=1): awk нет; DBG=1 — журнал nfqws2 в log.*
rul() { $I $1 POSTROUTING -p tcp --dport 443 --sport $2 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $3 --queue-bypass; }
fin() { rul -D 41000:41999 291; rul -D 42000:42999 292; kill $PS; }; trap 'fin 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
P=$(/system/bin/ps -A -o PID,ARGS | awk '/qnum=200 / && !/awk/ {print $1; exit}'); [ -n "$P" ] || exit 1
# аргументы — из памяти процесса: /proc/…/cmdline на ядре 3.18 обрезан на 4096 Б (24.12 стенд терял профиль «все сайты»)
set -- $(sed 's/.*) //' /proc/$P/stat); eval "A=\${46} E=\${47}"; /system/bin/dd if=/proc/$P/mem bs=4096 skip=$((A/4096)) count=$((E/4096-A/4096+1)) 2>/dev/null | tail -c +$((A%4096+1)) | head -c $((E-A)) > cmd; echo "аргументы: $(wc -c < cmd) Б"
for e in orig:291 fix:292; do tr '\0' '\n' < cmd | sed "1d; s/^--qnum=200$/--qnum=${e#*:}${DBG:+\n--debug}/" | tr '\n' '\0' > args.${e%:*}; ( exec xargs -0 -n 4000 -s 130000 ./nfqws2-${e%:*} < args.${e%:*} ) > log.${e%:*} 2>&1 & done
sleep 2; PS=$(/system/bin/ps -A -o PID,ARGS | awk '/qnum=29[12] / && !/awk|xargs/ {print $1}'); echo "запущено: $(echo $PS | wc -w)"; [ "$(echo $PS | wc -w)" = 2 ] || { tail -n 3 log.*; exit 1; }
rul -I 41000:41999 291; rul -I 42000:42999 292
N=${KR:-4}; n=0
for h in www.facebook.com www.instagram.com discord.com rutracker.org x.com www.youtube.com i.ytimg.com medium.com www.linkedin.com signal.org github.com cloudflare-dns.com; do n=$((n+1)); (
 a=$(ping -c1 -W2 $h | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'); [ -n "$a" ] || { echo "$h нет-адреса"; exit; }; k=0
 while [ $k -lt $N ]; do for e in orig:41 fix:42; do p=$((${e#*:}*1000+n*50+k*4)); echo "$h ${e%:*} $($VG 3985 -c "$M/bin/curl -sk -o /dev/null -m 6 --local-port $p-$((p+3)) --resolve $h:443:$a -w '%{http_code} %{time_appconnect}' https://$h/")" >> $O/$n.${e%:*} & done; sleep 1; k=$((k+1)); done; wait ) & W="$W $!"; done; wait $W
cat $O/* | awk '{k=$1" "$2;h[$1]=1;n[k]++;if($3+0>0){g[k]++;s[k]+=$4}} END{for(x in h){printf "%-22s",x;split("orig fix",e," ");for(i=1;i<=2;i++){k=x" "e[i];printf " | %s %d/%d %.2f",e[i],g[k],n[k],g[k]?s[k]/g[k]:0;G[i]+=g[k];T[i]+=n[k]}print ""} printf "ИТОГО orig %d/%d, fix %d/%d\n",G[1],T[1],G[2],T[2]}' | sort
