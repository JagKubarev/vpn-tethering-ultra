sc() { p=$(cat /data/local/tmp/vpn_tether_zscan.pid 2>/dev/null); [ -n "$p" ] && kill -0 $p 2>/dev/null; }
i=0; while sc && [ $i -lt 100 ]; do sleep 2; i=$((i+1)); done; sc && { echo "проверка обхода не кончилась"; exit 1; }; echo "ждал проверку $((i*2)) с"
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
 if [ $# -gt 0 ]; then $M/bin/nfqws2-arm64 --qnum=$Q --uid=0:3998 --bind-fix4 --lua-init=@$L/zapret-lib.lua --lua-init=@$L/zapret-antidpi.lua --lua-init=@$L/zapret-auto.lua --lua-init=@$L/custom_funcs.lua --lua-init=@$L/vpn-tether.lua --lua-init=@/data/local/tmp/ext.lua --blob=mx:@$B/tls_clienthello_max_ru.bin --blob=st:@$B/stun.bin --filter-tcp=443 "$@" > $D/nq 2>&1 & NP=$!
  i=0; while ! grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done; kill -0 $NP 2>/dev/null || { echo "$n: nfqws2 не встал: $(tail -1 $D/nq)"; return; }; fi
 export SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts
 [ -s $D/cred ] || ( umask 077; cd $D; timeout 15 $T/opx -country EU -api-address api2.sec-tunnel.com -list-proxies > $D/cred 2>$D/cred.err )
 LG=$(sed -n 's/^Proxy login: *//p' $D/cred); PW=$(sed -n 's/^Proxy password: *//p' $D/cred); [ -n "$LG" ] || { echo "нет логина: $(grep -v -i passw $D/cred.err | tail -1 | cut -c1-200)"; return; }
 [ -e $D/said ] || echo "выдал API: $(grep -oE '77\.111\.[0-9.]+' $D/cred | tr '\n' ' ')"
 ( umask 077; printf 'proxy-user = "%s:%s"\n' "$LG" "$PW" > $D/cfg )

 X="-s -K $D/cfg --proxy-insecure --interface $W --resolve eu0.sec-tunnel.com:443:77.111.247.19 -x https://eu0.sec-tunnel.com:443"; P=""; rm -f $D/r* $D/u*
 for j in 1 2 3; do $C $X -m 5 -o /dev/null -w '%{http_code}' https://www.cloudflare.com/cdn-cgi/trace > $D/r$j 2>/dev/null & P="$P $!"; done
 for u in $US; do ( head -c $u /dev/zero | $C $X -m 5 -H 'Expect:' -o /dev/null -w "%{http_code}" --data-binary @- https://speed.cloudflare.com/__up > $D/u$u 2>/dev/null ) & P="$P $!"; done
 for h in $HS; do for j in 1 2; do $C -sk --http1.1 -m 5 --interface $W -o /dev/null -w '%{time_appconnect}' https://$h/ > $D/r_$h.$j 2>/dev/null & P="$P $!"; done; done; wait $P
 o=0; for j in 1 2 3; do [ "$(cat $D/r$j)" = 200 ] && o=$((o+1)); done
 l="$n: Opera $o/3; отдача:"; for u in $US; do [ "$(cat $D/u$u)" = 200 ] && l="$l $u"; done; l="$l; сайты:"
 for h in $HS; do o=0; for j in 1 2; do case "$(cat $D/r_$h.$j)" in 0.000000|'') ;; *) o=$((o+1));; esac; done; l="$l $o"; done; sc && l="$l [ШЛА ПРОВЕРКА]"; echo "$l"
 [ -n "$NP" ] && kill $NP; NP=""; sleep 0.4; }
RA="--out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1"; FK="--payload=tls_client_hello --lua-desync=fake:blob=st:tcp_ts=-10000 --lua-desync=fake:blob=mx:tcp_seq=-10000 --lua-desync=multisplit:pos=midsld"
LH="--payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2"
echo "wan $W"
T=/data/local/tmp; P0="--payload=tls_client_hello"; US="500 1000 2000 4000 20000"; HS="discord.com x.com"
echo "сайты: $HS"
v "без продления" --payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2
v "rst" --out-range=a --payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2 --payload=all --lua-desync=vt_ext:mode=rst
v "fin" --out-range=a --payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2 --payload=all --lua-desync=vt_ext:mode=fin
v "far" --out-range=a --payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2 --payload=all --lua-desync=vt_ext:mode=far
v "syn" --out-range=a --payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2 --payload=all --lua-desync=vt_ext:mode=syn
v "back" --out-range=a --payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2 --payload=all --lua-desync=vt_ext:mode=back
v "wrap" --out-range=a --payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2 --payload=all --lua-desync=vt_ext:mode=wrap
v "every" --out-range=a --payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2 --payload=all --lua-desync=vt_ext:mode=every
