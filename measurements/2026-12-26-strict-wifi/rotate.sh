# варианты приёма к api.cloudflareclient.com, по 6 соединений; только GET / (404 — открылось), регистраций нет
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; [ -x $C ] || C=curl; L=$M/zapret2/lua; B=$M/zapret2/blobs; Q=204; D=/data/local/tmp/mrt3; mkdir -p $D; H=api.cloudflareclient.com; W=$(sed -n "s/^wan=//p" $M/status); NP=""
MK="-m owner --uid-owner 0 ! --gid-owner 3999 -j CONNMARK --set-xmark 0x08000000/0x08000000"
R1="VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN"
R2="-o $W -m connmark --mark 0x08000000/0x08000000 -p tcp --dport 443 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
I="iptables -w 3 -t mangle"
off() { iptables -w 3 -t nat -D OUTPUT -m owner --uid-owner 0 -p tcp -j RETURN; [ -n "$NP" ] && kill $NP; $I -D POSTROUTING $R2; $I -D ${R1% 1 *} ${R1#* 1 }; $I -D OUTPUT $MK; rm -rf $D; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP
iptables -w 3 -t nat -I OUTPUT 1 -m owner --uid-owner 0 -p tcp -j RETURN; $I -I OUTPUT 1 $MK; $I -I $R1; $I -I POSTROUTING 1 $R2
v() { n="$1"; shift; NP=""
 if [ $# -gt 0 ]; then $M/bin/nfqws2-arm64 --qnum=$Q --uid=0:3998 --bind-fix4 --lua-init=@$L/zapret-lib.lua --lua-init=@$L/zapret-antidpi.lua --lua-init=@$L/zapret-auto.lua --lua-init=@$L/custom_funcs.lua --lua-init=@$L/vpn-tether.lua --blob=mx:@$B/tls_clienthello_max_ru.bin --blob=st:@$B/stun.bin --filter-tcp=443 "$@" > $D/nq 2>&1 & NP=$!
  i=0; while ! grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done; kill -0 $NP 2>/dev/null || { echo "$n: nfqws2 не встал: $(tail -1 $D/nq)"; return; }; fi
 for z in 1 2 3 4; do echo "-- заход $z"
 P=""; rm -f $D/r*; for h in $HS; do H=${h%%=*}; X=${h#*=}; U=$H; case $H in *:*) ;; *) H=$H:443;; esac; RS=""; [ "$X" != "$h" ] && RS="--resolve $H:$X"; case $U in */*) RS="";; esac
  for i in 1; do $C -sk --http1.1 -m 5 --interface $W -r 0-30000 -o /dev/null $RS -w "%{http_code}/%{time_appconnect}/%{size_download}/%{time_total}" https://$U/ > "$D/r$h.$i" 2>/dev/null & P="$P $!"; done; done; wait $P
 echo "== $n"; for h in $HS; do printf '%s: ' "$h"; for i in 1; do o=$(cat "$D/r$h.$i"); case $o in */0.000000/*) printf 'X ';; *) printf '%s ' "$o";; esac; done; echo; done
 done
 [ -n "$NP" ] && kill $NP; NP=""; sleep 0.4; }
RA="--out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1"; FK="--payload=tls_client_hello --lua-desync=fake:blob=st:tcp_ts=-10000 --lua-desync=fake:blob=mx:tcp_seq=-10000 --lua-desync=multisplit:pos=midsld"
LH="--payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2"
echo "wan $W"
HS="speed.cloudflare.com cloudflare-dns.com dns.zapret.moe api.cloudflareclient.com discord.com x.com rutracker.org www.linkedin.com www.facebook.com www.wikipedia.org"
F="--lua-desync=fake:blob=st:repeats=2:tcp_ts=-10000 --lua-desync=fake:blob=mx:repeats=2:tcp_ts=-10000"; P="--payload=tls_client_hello"
MD="--lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"
MD2="multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"
CI="--in-range=-s34228 --out-range=-s34228 --payload=all --lua-desync=circular:key=vtsvc:failure_detector=vt_alt_failure:fails=1:time=300:retrans=2:reset --in-range=x --out-range=-s34228 $P"
CI="$CI --lua-desync=fake:blob=st:repeats=2:tcp_ts=-10000:strategy=1 --lua-desync=fake:blob=mx:repeats=2:tcp_ts=-10000:strategy=1 --lua-desync=$MD2:strategy=1"
CI="$CI --lua-desync=fake:blob=mx:repeats=2:tcp_ts=-10000:strategy=2 --lua-desync=fake:blob=st:repeats=2:tcp_ts=-10000:strategy=2 --lua-desync=$MD2:strategy=2"
HS="cloudflare-dns.com dns.zapret.moe dns.quad9.net dns.google discord.com api.cloudflareclient.com consumer-masque.cloudflareclient.com=162.159.198.2 accounts.firefox.com p.m1.fastly-masque.net:2499"
v "чередование" $CI
