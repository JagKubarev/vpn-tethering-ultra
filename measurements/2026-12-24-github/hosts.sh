#!/system/bin/sh
# Какие серверы глохнут после простоя и держит ли их пустой ACK (bin/vtpoke). Запрос, пауза, второй запрос тем же соединением; группа 3984
# (через обход, мимо AdGuard). hosts.sh 1 — пауза 12 с по серверам, 2 прохода; 2 — порог 4–12 с; 3 — 12 и 40 с без пакетов / пакет раз в 3 с / раз в 6 с. ~1 мин
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/ghh$1; rm -rf $T; mkdir $T; chmod 777 $T; trap 'rm -rf $T' EXIT
IF=$(ip route get 8.8.8.8 | sed -n '1s/.* dev \([^ ]*\).*/\1/p'); echo "$(date +%T) $IF"
W="-w '%{num_connects} %{time_starttransfer} %{http_code} %{remote_ip} rc=%{exitcode}\n'"
# метка url пауза порт
one() { o=$($M/bin/vtgid-arm64 3984 -c "$M/bin/curl -sk -o /dev/null -o /dev/null -m $5 --local-port $4 --rate $((3600/$3))/h $W $2 $2" 2>&1 | tail -n 2 | tr '\n' ' '); echo "$1 $3 $(echo $2 | cut -d/ -f3) $o" >> $T/r; }
poke() { while [ ! -f $T/stop ]; do a=$(ss -tn state established "( sport >= :$2 and sport <= :$3 )" 2>/dev/null | awk 'NR>1{n=split($3,l,":");m=split($4,r,":");printf " %s %s %s %s",l[1],l[2],r[1],r[2]}'); [ -n "$a" ] && $M/bin/vtpoke-arm64 $IF $a; sleep $1; done; }
P=; n=0; A=https://github.githubassets.com/favicons/favicon.svg; B="https://avatars.githubusercontent.com/u/9919?s=40"
case $1 in
1) for k in 1 2; do for h in github.githubassets.com avatars.githubusercontent.com www.reddit.com pypi.org www.fastly.com discord.com www.cloudflare.com cdn.jsdelivr.net www.instagram.com static.xx.fbcdn.net web.whatsapp.com www.google.com www.gstatic.com www.microsoft.com www.apple.com aws.amazon.com www.wikipedia.org signal.org store.steampowered.com ya.ru vk.com github.com; do one x https://$h/robots.txt 12 $((43000+n)) 10 & P="$P $!"; n=$((n+1)); sleep 0.15; done; done;;
2) for k in 1 2 3; do for s in 4 6 8 10 12; do one x $A $s $((43100+n)) 8 & P="$P $!"; n=$((n+1)); one x "$B" $s $((43100+n)) 8 & P="$P $!"; n=$((n+1)); sleep 0.2; done; done;;
3) poke 3 43200 43249 & poke 6 43250 43299 & for k in 1 2 3 4; do for s in 12 40; do one пакет3 $A $s $((43200+n)) 8 & P="$P $!"; one пакет6 $A $s $((43250+n)) 8 & P="$P $!"; one без $A $s $((43300+n)) 8 & P="$P $!"; n=$((n+1)); sleep 0.3; done; done;;
esac
wait $P; touch $T/stop
awk '{k=$1" "$2"с "$3;n[k]++;ip[k]=$7; if($9!="0")nw[k]++; else if($11=="000"||$13!="rc=0")b[k]++; else ok[k]++; if($6=="000"||$6=="")z[k]++}END{for(k in n)printf "%-44s жив %d, молчит %d, новое соед. %d, из %d  %s\n",k,ok[k],b[k],nw[k],n[k],ip[k]}' $T/r | sort; head -2 $T/r
