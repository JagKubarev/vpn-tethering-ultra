grep -q "^ *204 " /proc/net/netfilter/nfnetlink_queue && { echo "СТОП: очередь ЗАНЯТА"; exit 1; }
p=$(cat /data/local/tmp/vpn_tether_zscan.pid 2>/dev/null); [ -n "$p" ] && kill -0 $p 2>/dev/null && { echo "идёт подбор"; exit 1; }
# варианты приёма к api.cloudflareclient.com, по 6 соединений; только GET / (404 — открылось), регистраций нет
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; [ -x $C ] || C=curl; L=$M/zapret2/lua; B=$M/zapret2/blobs; Q=204; D=/data/local/tmp/muni; mkdir -p $D; H=api.cloudflareclient.com; W=$(sed -n "s/^wan=//p" $M/status); NP=""
MK="-m owner --uid-owner 0 ! --gid-owner 3999 -j CONNMARK --set-xmark 0x08000000/0x08000000"
R1="VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN"
R2="-o $W -m connmark --mark 0x08000000/0x08000000 -p tcp -m multiport --dports 443,2499,4443,8443 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
I="iptables -w 3 -t mangle"
off() { iptables -w 3 -t nat -D OUTPUT -m owner --uid-owner 0 -p tcp -j RETURN; [ -n "$NP" ] && kill $NP; $I -D POSTROUTING $R2; $I -D ${R1% 1 *} ${R1#* 1 }; $I -D OUTPUT $MK; rm -rf $D; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP
iptables -w 3 -t nat -I OUTPUT 1 -m owner --uid-owner 0 -p tcp -j RETURN; $I -I OUTPUT 1 $MK; $I -I $R1; $I -I POSTROUTING 1 $R2
lg() { PD=$(head -c 1500 /dev/zero | tr '\0' a); LP=""; rm -f $D/l*; for h in $LGH; do for i in 1 2 3; do ( u="https://$h/"; echo "$h $($C -sk -m 6 --http1.1 --interface $W --rate 360/h -H "X-Pad: $PD" -w '%{http_code}/%{time_total}/+%{num_connects} ' -o /dev/null $u -o /dev/null $u -o /dev/null $u -o /dev/null $u)" > $D/l$h.$i ) & LP="$LP $!"; done; done; wait $LP; echo "ДОЛГИЕ $n"; cat $D/l*; }
v() { n="$1"; shift; NP=""
 if [ $# -gt 0 ]; then $M/bin/nfqws2-arm64 --qnum=$Q --uid=0:3998 --bind-fix4 --lua-init=@$L/zapret-lib.lua --lua-init=@$L/zapret-antidpi.lua --lua-init=@$L/zapret-auto.lua --lua-init=@$L/custom_funcs.lua --lua-init=@$L/vpn-tether.lua --blob=mx:@$B/tls_clienthello_max_ru.bin --blob=st:@$B/stun.bin --filter-tcp=443,2499,4443,8443 "$@" > $D/nq 2>&1 & NP=$!
  i=0; while ! grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done; kill -0 $NP 2>/dev/null || { echo "$n: nfqws2 не встал: $(tail -1 $D/nq)"; return; }; fi
 P=""; rm -f $D/r*; for h in $HS; do H=${h%%=*}; X=${h#*=}; U=$H; case $H in *:*) ;; *) H=$H:443;; esac; RS=""; [ "$X" != "$h" ] && RS="--resolve $H:$X"; case $U in */*) RS="";; esac
  for i in $II; do $C -sk $CO --http1.1 -m 3 --interface $W -r 0-30000 -o /dev/null $RS -w "%{http_code}/%{time_appconnect}/%{size_download}" https://$U/ > "$D/r$h.$i" 2>/dev/null & P="$P $!"; done; done; wait $P
 echo "== $n"; for h in $HS; do printf '%s: ' "$h"; for i in $II; do o=$(cat "$D/r$h.$i"); case $o in */0.000000/*) printf 'X ';; *) printf '%s ' "$o";; esac; done; echo; done
 [ -n "$LGH" ] && lg
 [ -n "$NP" ] && { kill -0 $NP && a=жив || a=УМЕР; echo "Q nfqws $a, в очередь $($I -nvxL POSTROUTING 1 | awk "{print \$1}") пак."; }
 [ -n "$NP" ] && kill $NP; NP=""; sleep 0.4; }
RA="--out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1"; FK="--payload=tls_client_hello --lua-desync=fake:blob=st:tcp_ts=-10000 --lua-desync=fake:blob=mx:tcp_seq=-10000 --lua-desync=multisplit:pos=midsld"
LH="--payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2"
echo "wan $W"
HS="${HX}"
F="--lua-desync=fake:blob=st:repeats=2:tcp_ts=-10000 --lua-desync=fake:blob=mx:repeats=2:tcp_ts=-10000"; P="--payload=tls_client_hello"
MD="--lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"
M2="--lua-desync=fake:blob=mx:repeats=2:tcp_ts=-10000"; S2="--lua-desync=fake:blob=st:repeats=2:tcp_ts=-10000"
MX="--lua-desync=fake:blob=mx:tcp_ts=-10000 --lua-desync=fake:blob=mx:tcp_seq=-10000"; SX="--lua-desync=fake:blob=st:tcp_ts=-10000 --lua-desync=fake:blob=st:tcp_seq=-10000"
L4="--lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2"
LS="--lua-desync=vt_long_hello:blob=mx:len=4000:tcp_seq=-10000"; LB="--lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots $LS"
r1() { case $1 in
 S) v "сейчас: STUN, TLS" $P $S2 $M2 $MD;; R) v "запасной: TLS, STUN" $P $M2 $S2 $MD;; p) v "длина(метка), разрез midsld" $P $L4 --lua-desync=multisplit:pos=midsld;; q) v "длина(метка), разрез 1+midsld" $P $L4 --lua-desync=multisplit:pos=1,midsld;; r) v "длина(метка), hostfakesplit" $P $L4 --lua-desync=hostfakesplit:host=max.ru:tcp_ts=-10000;; s) v "длина(метка), 2 куска наоборот" $P $L4 --lua-desync=multidisorder:pos=midsld;; u) v "длина(метка), TLS(метка), разрез midsld" $P $L4 $M2 --lua-desync=multisplit:pos=midsld;; w) v "длина(метка), разрез v6 по порядку" $P $L4 --lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1;;
 h) v "длина метка+seq" $P $LB;; i) v "длина, разрез посередине имени" $P $LB --lua-desync=multisplit:pos=midsld;; j) v "длина, разрез 1+имя" $P $LB --lua-desync=multisplit:pos=1,midsld;;
 k) v "длина, TLS без нарезки" $P $LB $MX;; l) v "TLS, длина без нарезки" $P $MX $LB;; m) v "STUN после длины, без нарезки" $P $LB $SX;; n) v "длина, hostfakesplit" $P $LB --lua-desync=hostfakesplit:host=max.ru:tcp_ts=-10000;;
 o) v "длина, 2 куска наоборот" $P $LB --lua-desync=multidisorder:pos=midsld;;
 0) v "без обхода";; a) v "STUN, TLS, нарезка (приём 1)" $P $SX $MX $MD;; b) v "TLS, STUN, нарезка (приём 3)" $P $MX $SX $MD;; c) v "длина (приём 2)" $P $L4;;
 d) v "длина, нарезка" $P $L4 $MD;; e) v "длина, TLS, нарезка" $P $L4 $MX $MD;; f) v "длина, STUN, нарезка" $P $L4 $SX $MD;; g) v "TLS, длина, нарезка" $P $MX $L4 $MD;; esac; }
echo "кривые: $($C -V | head -1 | cut -c1-90)"; for k in $O; do  Z=$(cat /data/local/tmp/vpn_tether_zscan.pid 2>/dev/null); [ -n "$Z" ] && kill -0 $Z 2>/dev/null && { echo "== СТОП: начался подбор"; break; }; echo "-- $k $(date +%T)"; r1 $k; done
