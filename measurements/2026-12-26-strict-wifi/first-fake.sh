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
 if [ $# -gt 0 ]; then $M/bin/nfqws2-arm64 --qnum=$Q --uid=0:3998 --bind-fix4 --lua-init=@$L/zapret-lib.lua --lua-init=@$L/zapret-antidpi.lua --lua-init=@$L/zapret-auto.lua --lua-init=@$L/custom_funcs.lua --lua-init=@$L/vpn-tether.lua --blob=mx:@$B/tls_clienthello_max_ru.bin --blob=st:@$B/stun.bin --filter-tcp=443 "$@" > $D/nq 2>&1 & NP=$!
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
T=/data/local/tmp; P0="--payload=tls_client_hello"; MD="--lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"; US="500 1000 2000 4000 8000 16000"; HS="discord.com cloudflare-dns.com www.facebook.com rutracker.org x.com"
echo "сайты: $HS"
v "контроль: длина 4000" $LH
v "контроль: max.ru" $P0 --lua-desync=fake:blob=mx:repeats=2:tcp_ts=-10000 $MD
v "контроль: STUN" $P0 --lua-desync=fake:blob=st:repeats=2:tcp_ts=-10000 $MD
v "TLS данные 16К (17 03 03)" $P0 --lua-desync=fake:blob=0x170303400082b70eee7f1a5039bef07ec2347f066ed08f5dc7512447e3404300026b6e545594a065685d64c4980bb8d4544a8721a99a01ad219eb59cf6a15ef6f15a1d830bb7ce09d6bbc004e7175c643c7decb0b580ec37bc9712dd2e6aaeb94bae8d2f9fa29c5a284c9ef7521829cf1079b080e9d74a1c10fcab6a4243d33656debe4c1ed79648e856e8f9a2f58c95f0ce4b39c15bffad5c2dfb8bb820b6119cba8ff88796ae5b05f280a68ced93b6b28cb0d1b358e6baab485565b9f49028d557d79a8a0e6451e15c705c15:repeats=2:tcp_ts=-10000 $MD
v "TLS alert" $P0 --lua-desync=fake:blob=0x15030300020100:repeats=2:tcp_ts=-10000 $MD
v "TLS CCS" $P0 --lua-desync=fake:blob=0x140303000101:repeats=2:tcp_ts=-10000 $MD
v "ServerHello" $P0 --lua-desync=fake:blob=0x160303007a020000760303f173541b4438a25cf76312d4eeb3c2246879bf00b3cf8ed13abf129a3097ad9620b442d6d1bdef4850c3f465442eb300c337a648a6c0dbdd73fc95f5c2c451859a130100002e002b0002030400330024001d00200000000000000000000000000000000000000000000000000000000000000000:repeats=2:tcp_ts=-10000 $MD
v "HTTP GET" $P0 --lua-desync=fake:blob=0x474554202f20485454502f312e310d0a486f73743a2079612e72750d0a0d0a:repeats=2:tcp_ts=-10000 $MD
v "SSH" $P0 --lua-desync=fake:blob=0x5353482d322e302d4f70656e5353485f392e360d0a:repeats=2:tcp_ts=-10000 $MD
v "BitTorrent" $P0 --lua-desync=fake:blob=0x13426974546f7272656e742070726f746f636f6c000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000:repeats=2:tcp_ts=-10000 $MD
v "случайные 100 Б" $P0 --lua-desync=fake:blob=0xfe80d40aa39dfb9249f40c3ee37d961445c806f58c7cf2127dfa894f9296fcf33c08409990ac970dedb3b843120181e9376107dbdaf6c5f3c86497ee219b01dd92f19f4954f4fea94ed9182375882b200daadb23cff9193f3e70384495e04c5d5ed35222:repeats=2:tcp_ts=-10000 $MD
v "начало TLS 16 03 01 02" $P0 --lua-desync=fake:blob=0x16030102:repeats=2:tcp_ts=-10000 $MD
