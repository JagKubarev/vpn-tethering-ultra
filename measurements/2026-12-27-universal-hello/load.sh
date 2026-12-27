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
 head -c 60000 /dev/zero | tr '\0' a > $D/up
 echo "== $s"; for u in https://discord.com/api/v9/auth/login https://x.com/ https://www.linkedin.com/ https://www.reddit.com/; do printf 'отдача 60 КБ %s: ' $u; for k in 1 2 3; do $C -sk --http1.1 -m 6 --interface $W -H 'Expect:' -H 'Content-Type: application/octet-stream' --data-binary @$D/up -o /dev/null -w '%{size_upload}/%{http_code}/%{time_total} ' $u & done; wait $!; sleep 1; echo; done
 printf 'скачивание, КБ/с: '; for u in "https://speed.cloudflare.com/__down?bytes=5000000" "https://speed.cloudflare.com/__down?bytes=5000000"; do printf '%s ' $(( $($C -sk --http1.1 -m 10 --interface $W -o /dev/null -w '%{speed_download}' "$u" | cut -d. -f1) / 1024 )); done; echo
 kill $NP; NP=""; sleep 0.5; }
for s in "$@"; do sc && { echo "СТОП: подбор"; break; }; run $s; done
