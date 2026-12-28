# wv.sh ПОПЫТОК — вызвать волну Google прямыми запросами к закрытым именам (группа 3998 — мимо обхода), в волну — короткий список приёмов
cd /data/local/tmp/nb; M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; : > wv.log; say() { echo "$(date +%T) $*" >> wv.log; }
c() { $V 3998 -c "curl -s -o /dev/null -m 4 -w '%{http_code}' $1://www.google.com/generate_204"; }
ip4() { su 2000 -c "ping -c1 -W2 $1" 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'; }
sed "s/RD/$(ip4 www.reddit.com)/;s/LI/$(ip4 www.linkedin.com)/;s/DC/$(ip4 discord.com)/" wv.ip > ub.ip
sed 's/#.*//' $M/zapret/list-default.txt | tr -d ' \r' | grep -E '^[a-z0-9.-]+\.[a-z]+$' | grep -v -e google -e youtube -e '\.ru$' | head -150 > sites
t=0; while [ $t -lt $1 ]; do t=$((t+1)); k=0
 while [ $k -lt 8 ]; do sh $M/webctl.sh net-renew >/dev/null 2>&1; i=0; e=""; while [ $i -lt 20 ]; do sleep 2; e=$($V 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=as,query'" | tr '\n' ' '); case "$e" in *[0-9].[0-9]*) break;; esac; i=$((i+1)); done; case "$e" in *AS31205*) break;; esac; k=$((k+1)); done
 sleep 5; say "попытка $t: $e до: https $(c https) http $(c http)"
 n=0; w=""; f=""; for r in 1 2; do while read -r h; do ( x=$($V 3998 -c "curl -s -o /dev/null -m 5 -w '%{http_code}' https://$h/"); echo $x >> ld ) & w="$w $!"; n=$((n+1)); [ $((n%8)) = 0 ] && { wait $w; w=""; }
   [ $((n%40)) = 0 ] && [ "$(c https)" = 000 ] && [ "$(c http)" = 204 ] && { sleep 2; [ "$(c https)" = 000 ] && { f=1; break; }; }; done < sites; [ -n "$f" ] && break; done; wait
 say "нагрузка: $n запросов, ответили $(grep -vc 000 ld)"; rm -f ld
 i=0; while [ -z "$f" ] && [ $i -lt 24 ]; do [ "$(c https)" = 000 ] && [ "$(c http)" = 204 ] && f=1 || sleep 8; i=$((i+1)); done
 [ -n "$f" ] || { say "волны нет"; continue; }
 say "ВОЛНА"; echo "$e" > exit; for p in 1 2 3; do NR=1 sh nbo.sh wv.list /data/local/tmp/nb/w.$t 2>>err.w; g="https $(c https) http $(c http)"; say "круг $p, Google $g"; case "$g" in *"https 000"*) ;; *) break;; esac; done; done
sh $M/webctl.sh net-renew >/dev/null 2>&1; say КОНЕЦ
