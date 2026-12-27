sc() { p=$(cat /data/local/tmp/vpn_tether_zscan.pid 2>/dev/null); [ -n "$p" ] && kill -0 $p 2>/dev/null; }
i=0; while sc && [ $i -lt 60 ]; do sleep 2; i=$((i+1)); done; sc && { echo "проверка обхода не кончилась"; exit 1; }
M=/data/adb/modules/vpn-to-hotspot-usb; Z=$M/zapret2; C=$M/bin/curl; Q=204; D=/data/local/tmp/vtst; mkdir -p $D
W=$(sed -n "s/^wan=//p" $M/status); NP=""; I="iptables -w 3 -t mangle"
MK="-m owner --uid-owner 0 ! --gid-owner 3999 -j CONNMARK --set-xmark 0x08000000/0x08000000"
R1="VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN"
R3="-i $W -m connmark --mark 0x08000000/0x08000000 -p tcp -m multiport --sports 80,443 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:15 -j NFQUEUE --queue-num $Q --queue-bypass"
R2="-o $W -m connmark --mark 0x08000000/0x08000000 -p tcp -m multiport --dports 80,443 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
off() { iptables -w 3 -t nat -D OUTPUT -m owner --uid-owner 0 -p tcp -j RETURN; [ -n "$NP" ] && kill $NP; $I -D POSTROUTING $R2; $I -D PREROUTING $R3; $I -D ${R1% 1 *} ${R1#* 1 }; $I -D OUTPUT $MK; rm -rf $D; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP
iptables -w 3 -t nat -I OUTPUT 1 -m owner --uid-owner 0 -p tcp -j RETURN; $I -I OUTPUT 1 $MK; $I -I $R1; $I -I POSTROUTING 1 $R2; $I -I PREROUTING 1 $R3
HS="rutracker.org discord.com x.com www.facebook.com www.linkedin.com cloudflare-dns.com ru.wikipedia.org www.wikipedia.org github.com www.youtube.com www.instagram.com ya.ru закрыт"
echo "wan $W, сайтов $(echo $HS | wc -w), по 4 раза подряд"
run() { s=$1
 eval "$(LUA_DIR=$Z/lua BLOBS_DIR=$Z/blobs LISTS_DIR=$Z/lists LOG_DIR=/dev/null; . /data/local/tmp/ustr/$s.conf >/dev/null 2>&1; printf 'B=%s\nT=%s\n' "'$(echo $NFQWS_BASE_ARGS)'" "'$(echo $NFQWS_ARGS)'")"
 case "$B" in *zapret-auto.lua*) ;; *) B="$B --lua-init=@$Z/lua/zapret-auto.lua";; esac
 $M/bin/$NQ --qnum=$Q --uid=0:3998 --bind-fix4 $B --lua-init=@/data/local/tmp/vtl.lua $T > $D/nq 2>&1 & NP=$!
 i=0; while ! grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && [ $i -lt 40 ]; do sleep 0.1; i=$((i+1)); done
 kill -0 $NP 2>/dev/null || { echo "$s: nfqws2 не встал: $(tail -2 $D/nq)"; NP=""; return; }
 P=""; for h in $HS; do ( r=""; for j in 1 2 3 4; do u=$h; RS=''; [ $h = закрыт ] && { u=ya.ru; RS='--resolve ya.ru:443:77.111.247.19'; }; t=$($C -sk $RS --http1.1 -m 4 --interface $W -o /dev/null -w '%{time_appconnect}' https://$u/ 2>/dev/null); case "$t" in 0.000000|'') r="$r -";; *) r="$r $(echo $t | cut -c1-4)";; esac; done; echo "$r" > $D/r_$h ) & P="$P $!"; done; wait $P
 tot=0; l=""; for h in $HS; do o=$(tr ' ' '\n' < $D/r_$h | grep -c '^[0-9]'); tot=$((tot+o)); l="$l $h=$o"; done
 echo "$s: $tot/$(( $(echo $HS | wc -w) * 4 )) |$l"; [ "$V" = 1 ] && for h in $HS; do echo "   $h:$(cat $D/r_$h)"; done
 head -c 12000 /dev/zero | tr '\0' a > $D/up; P=""; rm -f $D/u_*; for h in discord.com/api/v9/auth/login x.com/ www.linkedin.com/ www.reddit.com/ cloudflare-dns.com/dns-query; do for j in 1 2; do ( $C -sk --http1.1 -m 7 --interface $W -H 'Expect:' -H 'Content-Type: application/octet-stream' --data-binary @$D/up -o /dev/null -w '%{http_code} ' https://$h > $D/u_$(echo $h | tr / _).$j ) & P="$P $!"; done; done; wait $P; echo "   отдача 12 КБ: $(cat $D/u_* | tr ' ' '\n' | grep -c '^[2-5]')/10 $(for f in $D/u_*; do grep -q '^000' $f && basename $f; done | tr '\n' ' ')"
 kill $NP; NP=""; sleep 0.5; }
for s in "$@"; do sc && { echo "СТОП: подбор"; break; }; run $s; done
