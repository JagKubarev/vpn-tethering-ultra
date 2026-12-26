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
 export SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts
 [ -s $D/cred ] || ( umask 077; cd $D; timeout 15 $T/opx -country EU -api-address api2.sec-tunnel.com -list-proxies > $D/cred 2>$D/cred.err )
 LG=$(sed -n 's/^Proxy login: *//p' $D/cred); PW=$(sed -n 's/^Proxy password: *//p' $D/cred); [ -n "$LG" ] || { echo "нет логина: $(grep -v -i passw $D/cred.err | tail -1 | cut -c1-200)"; return; }
 echo "выдал API: $(grep -oE '77\.111\.[0-9.]+' $D/cred | tr '\n' ' ')"
 ( umask 077; printf 'proxy-user = "%s:%s"\n' "$LG" "$PW" > $D/cfg )
 for x in 77.111.247.19 77.111.244.47; do
 X="-s -K $D/cfg --proxy-insecure --interface $W --resolve eu0.sec-tunnel.com:443:$x -x https://eu0.sec-tunnel.com:443"; P=""; rm -f $D/r*
 for j in 1 2 3 4 5 6; do $C $X -m 8 https://www.cloudflare.com/cdn-cgi/trace > $D/r$j 2>/dev/null & P="$P $!"; done; wait $P
 echo "== $x: открылось $(grep -l '^loc=' $D/r? | wc -l) из 6, выход $(grep -h '^loc=' $D/r? | sort | uniq -c | tr '\n' ' ')"; grep -q '^loc=' $D/r? || continue
 $C $X -m 10 -o /dev/null -w "загрузка: %{http_code}, %{size_download} Б, %{speed_download} Б/с\n" "https://speed.cloudflare.com/__down?bytes=8000000"
 P=""; for u in 1000 3000 6000 20000 200000; do ( head -c $u /dev/zero | $C $X -m 8 -H 'Expect:' -o /dev/null -w "отдача $u Б: %{http_code}" --data-binary @- https://speed.cloudflare.com/__up > $D/u$u ) & P="$P $!"; done; wait $P; for u in 1000 3000 6000 20000 200000; do echo "$(cat $D/u$u)"; done; done
 [ -n "$NP" ] && kill $NP; NP=""; sleep 0.4; }
RA="--out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1"; FK="--payload=tls_client_hello --lua-desync=fake:blob=st:tcp_ts=-10000 --lua-desync=fake:blob=mx:tcp_seq=-10000 --lua-desync=multisplit:pos=midsld"
LH="--payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2"
echo "wan $W"
T=/data/local/tmp; IPS="27 из 119: 77.111.244.32 77.111.244.33 77.111.244.34 77.111.244.4 77.111.244.5 77.111.247.106 77.111.247.19 77.111.247.23 77.111.247.24 77.111.247.25 77.111.247.26 77.111.247.27 77.111.247.28 77.111.247.29 77.111.247.32 77.111.247.33 77.111.247.34 77.111.247.35 77.111.247.36 77.111.247.37 77.111.247.38 77.111.247.42 77.111.247.70 77.111.247.78 77.111.247.80 77.111.247.83 77.111.247.84 77.111.244.37 77.111.244.210 77.111.247.79 77.111.244.26"
v "длина" $LH
