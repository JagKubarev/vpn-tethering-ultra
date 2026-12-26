# варианты приёма к api.cloudflareclient.com, по 6 соединений; только GET / (404 — открылось), регистраций нет
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; L=$M/zapret2/lua; B=$M/zapret2/blobs; Q=204; D=/data/local/tmp/mrt3; mkdir -p $D; H=api.cloudflareclient.com; W=wlan0; NP=""
MK="-m owner --uid-owner 0 ! --gid-owner 3999 -j CONNMARK --set-xmark 0x08000000/0x08000000"
R1="VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN"
R2="-o $W -m connmark --mark 0x08000000/0x08000000 -p tcp --dport 443 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
I="iptables -w 3 -t mangle"
off() { [ -n "$NP" ] && kill $NP; $I -D POSTROUTING $R2; $I -D ${R1% 1 *} ${R1#* 1 }; $I -D OUTPUT $MK; rm -rf $D; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP
$I -I OUTPUT 1 $MK; $I -I $R1; $I -I POSTROUTING 1 $R2
v() { n="$1"; shift; NP=""
 if [ $# -gt 0 ]; then $M/bin/nfqws2-arm64 --qnum=$Q --uid=0:3998 --bind-fix4 --lua-init=@$L/zapret-lib.lua --lua-init=@$L/zapret-antidpi.lua --lua-init=@$L/zapret-auto.lua --lua-init=@$L/custom_funcs.lua --lua-init=@$L/vpn-tether.lua --blob=mx:@$B/tls_clienthello_max_ru.bin --blob=st:@$B/stun.bin --filter-tcp=443 "$@" > $D/nq 2>&1 & NP=$!
  i=0; while ! grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done; kill -0 $NP 2>/dev/null || { echo "$n: nfqws2 не встал: $(tail -1 $D/nq)"; return; }; fi
 P=""; for i in 1 2 3 4 5 6; do $C -sk --http1.1 -m 6 --interface $W -o /dev/null -w "%{http_code}/%{time_appconnect} " https://$H/ > $D/r$i 2>&1 & P="$P $!"; done; wait $P; echo "$n: $(cat $D/r?)"
 [ -n "$NP" ] && kill $NP; NP=""; sleep 0.4; }
RA="--out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1"; FK="--payload=tls_client_hello --lua-desync=fake:blob=st:tcp_ts=-10000 --lua-desync=fake:blob=mx:tcp_seq=-10000 --lua-desync=multisplit:pos=midsld"
LH="--payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2"
v "без обхода"
v "длина приветствия" $LH
v "малое окно" $RA
v "малое окно + подделки" $RA $FK
v "малое окно + длина" $RA $LH
