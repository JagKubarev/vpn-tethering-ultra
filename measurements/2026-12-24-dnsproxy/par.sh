# [BOTH=1 — в 5472 мертвы оба Google; RUD=1 — в 5472 и 5475 мёртв Яндекс (.ru)] sh par.sh СЕКУНД — копия рабочего dnsproxy (его аргументы) с одним мёртвым адресом Google: 5471 — 7.0.0.1 без SYN, 5472 — 7.0.0.2 принял и молчит, оба parallel; 5475 — как сейчас (имя), всё живо; 5476 — parallel, всё живо
S=$1; T=/data/local/tmp/vtpar; cd $T || exit 1; rm -f stop; M=/data/adb/modules/vpn-to-hotspot-usb; O=$(ls $M/bin/dnsproxy-arm* | head -n 1); VG=$(ls $M/bin/vtgid-arm* | head -n 1); CD=SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts
B=$(ls /data/adb/ksu/bin/busybox /data/adb/magisk/busybox 2>/dev/null | head -n 1)
R="-p tcp -d 7.0.0.2 --dport 443 -j DNAT --to-destination 127.0.0.1:9443"; F="-d 7.0.0.1 -j DROP"
trap 'for q in 5471 5472 5475 5476 9443; do pkill -f "[p] $q "; done; pkill -f "[p] 9443"; iptables -t nat -D OUTPUT $R; iptables -D OUTPUT $F' EXIT; trap 'exit 1' INT TERM HUP
iptables -t nat -I OUTPUT $R; iptables -I OUTPUT $F; $B nc -lk -p 9443 -e sleep 100 &
for p in $(pidof ${O##*/}); do tr '\0' ' ' < /proc/$p/cmdline | grep -q ' -p 5354 ' && P=$p; done
A=$(tr '\0' ' ' < /proc/$P/cmdline | sed 's/^[^ ]* //; s/-l 0.0.0.0 -p 5354 //; s/ -o [^ ]*//; s/--cache-optimistic//; s/--cache //; s/--cache-max-ttl=600//'); U="-u https://dns.google/dns-query"
d() { $VG 3999 -c "$CD exec $O -l 127.0.0.1 -p $1 $2" > log.$1 2>&1 & }
g() { echo "$A" | sed "s#$U#--upstream-mode=parallel -u https://8.8.8.8/dns-query -u https://$1/dns-query#; s#-f https://8.8.8.8/dns-query##" | { [ -n "$BOTH" ] && sed "s#-u https://8.8.8.8/dns-query#-u https://7.0.0.1/dns-query#" || cat; }; }
if [ -n "$RUD" ]; then sed "s#//77.88.8.8#//7.0.0.1#g; s#//77.88.8.1#//7.0.0.2#g" /data/local/tmp/vpn_tether_ru.ups > ru.dead; rud() { sed "s#/data/local/tmp/vpn_tether_ru.ups#$T/ru.dead#"; }; else rud() { cat; }; fi
d 5471 "$(g 7.0.0.1)"; d 5472 "$(g 7.0.0.2 | rud)"; d 5475 "$(echo "$A" | rud)"; d 5476 "$(g 8.8.4.4)"
i=0; while [ $i -lt $S ] && [ ! -f stop ]; do sleep 1; i=$((i+1)); done
for q in 5471 5472 5475 5476; do p=$(pgrep -f "[p] $q " | tail -n 1); echo "$q: exchange failed $(grep -c 'exchange failed' log.$q), строк $(grep -c . log.$q), $(grep 'exchange failed' log.$q | grep -oE 'upstream=[^ ]*' | sort | uniq -c | tr -s ' ' | tr '\n' ';') fd $(ls /proc/$p/fd | wc -l) $(grep VmRSS /proc/$p/status | tr -s '\t ' ' ')"; done > sum
