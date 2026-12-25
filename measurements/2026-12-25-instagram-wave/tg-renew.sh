#!/system/bin/sh
# Есть ли после смены адреса окно без фильтра: SYN к Telegram каждые ~0,3 с до, во время и после net-renew; контроль 1.1.1.1:80. Мимо обхода и WARP
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/tgr; rm -rf $T; mkdir $T; chmod 777 $T; C=$(command -v curl)
wan() { ip -4 -o addr show 2>/dev/null | awk '$2 ~ /^rmnet_data/ { print $2, $4; exit }'; }
tcpdump -ni any -tt -s 80 "tcp and (net 149.154.160.0/20 or net 91.108.56.0/22 or host 1.1.1.1) and port 80" > $T/dump 2>/dev/null & TD=$!
trap 'kill $TD 2>/dev/null; rm -rf $T' EXIT; sleep 1
( sleep 3; date +%s.%N > $T/renew; sh $M/webctl.sh net-renew > $T/renew.out 2>&1 ) &
E0=$(($(date +%s)+26)); old=; n=0
while [ $(date +%s) -lt $E0 ]; do
 W=$(wan); [ "$W" != "$old" ] && { echo "$(date +%s.%N) ${W:-нет}" >> $T/wan; old=$W; }
 i=${W%% *}; [ -n "$i" ] && for a in 1.1.1.1 149.154.167.51 149.154.175.50 91.108.56.130 149.154.167.99; do n=$((n+1)); $M/bin/vtgid-arm64 3994 -c "$C -s -o /dev/null -m 4 --interface $i -w '$a %{time_connect} %{http_code}\n' http://$a/" >> $T/r & done
 [ -n "$i" ] && sleep 0.12 || sleep 0.03; done; sleep 4; kill $TD; sleep 1
R=$(cat $T/renew); echo "смена адреса $(date -d @${R%.*} +%T): $(cat $T/renew.out)"; awk -v r=$R '{ printf "  %+.1f с интерфейс %s\n", $1-r, $2 }' $T/wan
awk -v r=$R '{ t=$1-r; for (i=1;i<=NF;i++) if ($i==">") { s=$(i-1); d=$(i+1); sub(/:$/,"",d) } sp=s; sub(/\.[0-9]+$/,"",sp); dp=d; sub(/\.[0-9]+$/,"",dp)
 if (/Flags \[S\]/) { if (!(s in q)) { q[s]=1; k[dp]++ ; if (t>0 && t<30) h[dp]++ } } if (/Flags \[S\.\]/) { a[sp]++; if (t>1 && !(sp in f)) f[sp]=t } if (/Flags \[R/ && sp !~ /^10\./) x[sp]++ }
 END { for (i in k) printf "%s попыток %d (в первые 30 с после команды %d), SYN-ACK %d, RST %d%s\n", i, k[i], h[i], a[i], x[i], (i in f) ? sprintf(", первый ответ +%.1f с", f[i]) : "" }' $T/dump | sort
U=$(awk -v r=$R '$1>r && $2!="нет" { print $1; exit }' $T/wan)
awk -v u=$U '{ t=$1-u; if (t<-0.3) next; for (i=1;i<=NF;i++) if ($i==">") { s=$(i-1); d=$(i+1); sub(/:$/,"",d) } sp=s; sub(/\.[0-9]+$/,"",sp); dp=d; sub(/\.[0-9]+$/,"",dp)
 if (/Flags \[S\]/) { if (!(dp in q)) q[dp]=t; if (t<3) n[dp]++ } if (/Flags \[S\.\]/ && !(sp in a)) a[sp]=t }
 END { for (i in q) printf "  после появления интерфейса: %s первый SYN %+.2f с, за 3 с %d шт., первый SYN-ACK %s\n", i, q[i], n[i], (i in a) ? sprintf("%+.2f с", a[i]) : "нет" }' $T/dump | sort
awk '{ c[$1" "($2>0?"соединилось":"нет")" "$3]++ } END { for (i in c) print "  curl", i, c[i] }' $T/r | sort
