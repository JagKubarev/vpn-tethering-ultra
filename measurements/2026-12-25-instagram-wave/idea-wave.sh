#!/system/bin/sh
# Волна Meta: чего ещё не пробовали — поддельный SYN-ACK (synack) один и с подделкой длины, срочный байт (oob), данные в SYN, чужие порты. Очереди 291–295, группы 3961–3965. idea-wave.sh
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; T=/data/local/tmp/idw.$$; mkdir $T; chmod 777 $T; J=""; B=$M/zapret2/blobs; Q=$M/zapret2/lua
LN="1:synack 2:synack+длина 3:oob 4:oob+длина 5:synack_ttl7+v6"
net() { $I -t nat $1 OUTPUT -p tcp -m owner --uid-owner 0 --gid-owner 3961-3965 -j RETURN; $I -t mangle $1 VPN_ZAPRET -p tcp -m owner --gid-owner 3961-3965 -j RETURN
 for l in $LN; do $I -t mangle $1 POSTROUTING -p tcp --dport 443 -m owner --gid-owner 396${l%%:*} -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 29${l%%:*} --queue-bypass; done; }
trap 'trap "" EXIT; net -D 2>/dev/null; kill $J 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP
F=--lua-desync=fake:blob=; N=--lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1; V="${F}st:tcp_ts=-10000:repeats=2 ${F}mx:tcp_ts=-10000:repeats=2 $N"
L="--lua-desync=vt_long_hello:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2:blob=mx"; S="--payload=empty --lua-desync=synack:repeats=2"; H1="--payload=tls_client_hello"
for l in $LN; do n=${l%%:*}; case $n in 1) a="$S";; 2) a="$S $H1 $L";; 3) a="--in-range=-s1 --lua-desync=oob:urp=b";; 4) a="--in-range=-s1 --lua-desync=oob:urp=b $H1 $L";; 5) a="$S:ip_ttl=7 $H1 $V";; esac
 $M/bin/nfqws2-arm64 --qnum=29$n --uid=0:3998 --bind-fix4 --lua-init=@$Q/zapret-lib.lua --lua-init=@$Q/zapret-antidpi.lua --lua-init=@$Q/vpn-tether.lua --lua-init=@/data/local/tmp/long.lua --blob=st:@$B/stun.bin --blob=mx:@$B/tls_clienthello_max_ru.bin --filter-tcp=443 $a > $T/q$n 2>&1 & J="$J $!"; done
sleep 0.8; for p in $J; do kill -0 $p 2>/dev/null || { echo "ERR nfqws2 $p не запустился"; tail -n 3 $T/q*; }; done; net -I
echo "НАЧАЛО-ИДЕИ $(date +%T)"; H=scontent-hel3-1.cdninstagram.com; w=""; r=0
while [ $r -lt 3 ]; do r=$((r+1)); for l in $LN; do for a in 57.144.74.192 31.13.72.53 157.240.205.63 151.101.1.140; do h=$H; [ $a = 151.101.1.140 ] && h=www.reddit.com; ( echo "$a ${l#*:} $($M/bin/vtgid-arm64 396${l%%:*} -c "curl -sk -o /dev/null -m 5 --resolve $h:443:$a -w '%{http_code}' https://$h/favicon.ico")" >> $T/r ) & w="$w $!"; done; done; sleep 0.7; done; wait $w
awk '{k=$2; n[k]++; a[$1]; m[$1,k]++; if($3!="000"){g[$1,k]++}} END{for(k in n){l="ИД " k ":"; for(x in a)l=l " " x " " g[x,k]+0 "/" m[x,k]; print l}}' $T/r | sort; cat $T/q* | grep -iE "error|attempt" | sort | uniq -c | head -5; echo "КОНЕЦ-ИДЕИ $(date +%T)"
