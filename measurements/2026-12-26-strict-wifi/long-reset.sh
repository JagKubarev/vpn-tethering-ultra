p=$(cat /data/local/tmp/vpn_tether_zscan.pid 2>/dev/null); [ -n "$p" ] && kill -0 $p 2>/dev/null && { echo "идёт проверка модуля"; exit 1; }
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; W=$(sed -n 's/^wan=//p' $M/status); I="iptables -w 3 -t mangle"; D=/data/local/tmp/lr; mkdir -p $D; Q=204; NP=""; L=$M/zapret2/lua; B=$M/zapret2/blobs
IP=77.111.247.19; NT="OUTPUT -m owner --uid-owner 0 -p tcp -d 77.111.247.19 -j RETURN"
MK="OUTPUT -m owner --uid-owner 0 ! --gid-owner 3999 -d 77.111.247.19 -j CONNMARK --set-xmark 0x08000000/0x08000000"
RT="VPN_ZAPRET -m connmark --mark 0x08000000/0x08000000 -j RETURN"
RQ="POSTROUTING -o $W -d 77.111.247.19 -m connmark --mark 0x08000000/0x08000000 -p tcp --dport 443 -m length --length 53:65535 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
off() { iptables -w 3 -t nat -D $NT; $I -D $MK; $I -D $RT; $I -D $RQ; [ -n "$NP" ] && kill $NP; rm -rf $D /data/local/tmp/lr.lua /data/local/tmp/lr.sh; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP
iptables -w 3 -t nat -I $NT; $I -I $MK; $I -I $RT; $I -I $RQ
pad() { head -c $1 /dev/zero | tr '\0' 'a'; }
many() { f=$D/cfg$2; : > $f; for j in 1 2 3 4 5 6 7 8; do echo "url = \"http://example.com/$j\""; echo "output = /dev/null"; done > $f
 $C -sk -m 5 --http1.1 --proxy-insecure --interface $W --resolve eu0.sec-tunnel.com:443:$IP -x https://eu0.sec-tunnel.com:443 -A "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/140.0 Mobile" -H "Cookie: a=$(pad $1)" -w '%{http_code} %{num_connects} %{time_total}\n' -K $f 2>/dev/null | awk '{ if ($1 == "407") ok++; else x = x " " $1; c += $2; t += $3; if ($3 > m) m = $3 } END { printf "%d/8 соед.%d всего %.1f с, худший %.1f%s", ok, c, t, m, (x != "" ? " [" x " ]" : "") }' > $D/o$2; }
up() { $M/bin/nfqws2-arm64 --qnum=$Q --uid=0:3998 --bind-fix4 --debug=@$D/nq --lua-init=@$L/zapret-lib.lua --lua-init=@$L/zapret-antidpi.lua --lua-init=@$L/zapret-auto.lua --lua-init=@$L/custom_funcs.lua --lua-init=@/data/local/tmp/lr.lua --blob=mx:@$B/tls_clienthello_max_ru.bin --filter-tcp=443 "$@" --payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2 >$D/out 2>&1 & NP=$!
 i=0; while ! grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done; kill -0 $NP || tail -3 $D/out; }

ctl() { echo "$(date +%H:%M:%S) прямо: имя wiki $(for j in 1 2 3; do $C -sk -o /dev/null -m 4 --interface $W --resolve ru.wikipedia.org:443:$IP -w '%{time_appconnect} ' https://ru.wikipedia.org/ & done; wait)| имя ya.ru на том же адресе $(for j in 1 2 3; do $C -sk -o /dev/null -m 4 --interface $W --resolve ya.ru:443:$IP -w '%{time_appconnect} ' https://ya.ru/ & done; wait)"; }
v() { n=$1; shift; : > $D/nq; up "$@"; PS=""; for k in a b c d e f; do many 1000 $k & PS="$PS $!"; done; for q in $PS; do wait $q; done; echo "$n: RST $(grep -c 'vt_long_reset: ' $D/nq)"; for k in a b c d e f; do echo "   $(cat $D/o$k)"; done; kill $NP; wait $NP 2>/dev/null; NP=""; }
big() { P=""; for j in 1 2 3 4 5 6; do ( $C -sk -m 6 --http1.1 --proxy-insecure --interface $W --resolve eu0.sec-tunnel.com:443:$IP -x https://eu0.sec-tunnel.com:443 -H "Cookie: a=$(pad $1)" -o /dev/null -w '%{http_code}/%{time_total}' http://example.com/ > $D/b$j 2>/dev/null; echo "/rc$? " >> $D/b$j ) & P="$P $!"; done; for q in $P; do wait $q; done; cat $D/b? | tr '\n' ' '; echo; }
for m in "как сейчас" "сброс"; do [ "$m" = сброс ] && a="--payload=all --lua-desync=vt_long_reset" || a=""; : > $D/nq; up $a; echo "$m 2500: $(big 2500)"; echo "$m 5000: $(big 5000)"; echo "RST $(grep -c 'vt_long_reset: ' $D/nq)"; kill $NP; wait $NP 2>/dev/null; NP=""; done
grep 'vt_long_reset: ' $D/nq | cut -c1-100 | head -3
