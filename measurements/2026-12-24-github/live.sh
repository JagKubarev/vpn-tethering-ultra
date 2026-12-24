#!/system/bin/sh
# Проверка рабочего модуля: 3984 — мимо AdGuard через обход, 2000 — через AdGuard. Соединение живо 5 с (шаг 1 с) и с паузами по 9 с (36 с); закрытые сайты. ~40 с
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/vt_lv; rm -rf $T; mkdir $T; chmod 777 $T; cp $M/bin/curl $T/c; chmod 755 $T/c; trap 'rm -rf $T' EXIT; P=
sv() { if [ $1 = 2000 ]; then su 2000 -c "$2"; else $M/bin/vtgid-arm64 $1 -c "$2"; fi; }
hold() { u=https://$2/robots.txt; O="-o /dev/null"; o=$(sv $1 "$T/c -sk $4 $O $O $O $O $O -m 4 --rate $3 -w '%{http_code}:%{num_connects} ' $u $u $u $u $u" 2>/dev/null); echo "$1 $3 $2 $o" >> $T/h; }
for k in 1 2; do for g in 3984 2000; do for h in github.githubassets.com avatars.githubusercontent.com www.reddit.com www.apple.com pypi.org store.steampowered.com github.com; do
 hold $g $h 3600/h "" & P="$P $!"; hold $g $h 3600/h "--curves X25519MLKEM768:X25519" & P="$P $!"; [ $k = 1 ] && { hold $g $h 400/h "" & P="$P $!"; }; done; sleep 2; done; done; wait $P
awk '{k=$1" "$2; n[k]++; b=0; for(i=4;i<=8;i++){split($i,a,":"); if(a[1]=="000"||a[1]=="")b=1; if(i>4&&a[2]!="0")b=1} if(b){bad[k]++; print "плохо:",$0}} END{for(k in n)print k, "целы", n[k]-bad[k], "из", n[k]}' $T/h; P=
for k in 1 2 3; do for h in rutracker.org nnmclub.to www.linkedin.com www.patreon.com www.facebook.com www.instagram.com discord.com x.com medium.com meduza.io www.cloudflare.com www.wikipedia.org www.youtube.com signal.org; do ( echo "$h $(sv 3984 "$T/c -sk -o /dev/null -m 6 -w '%{http_code} %{time_appconnect}' https://$h/")" >> $T/s ) & P="$P $!"; done; wait $P; P=; done
awk '{n++; if($2!="000"){o++;s+=$3}else print "молчит:",$1} END{printf "сайты %d/%d, TLS %.2f\n",o,n,s/o}' $T/s
