#!/system/bin/sh
# Волна Meta: малое окно один раз и дважды (vt_wssize_ramp:req, как у Play с 26.12), с подделкой длины приветствия (long.lua) и без; плюс v6. Свои nfqws2 — очереди 291–295,
# группы 3961–3965; пакеты — /data/local/tmp/winwave-ЧЧММ.pcap (только заголовки). win-wave.sh
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; T=/data/local/tmp/winw.$$; mkdir $T; chmod 777 $T; J=""; B=$M/zapret2/blobs; Q=$M/zapret2/lua; W=$(sed -n 's/^wan=//p' $M/status)
PC=/data/local/tmp/winwave-$(date +%H%M).pcap; LN="1:окно 2:окно_дважды 3:длина+окно_дважды 4:длина 5:v6"
net() { $I -t nat $1 OUTPUT -p tcp -m owner --uid-owner 0 --gid-owner 3961-3965 -j RETURN; $I -t mangle $1 VPN_ZAPRET -p tcp -m owner --gid-owner 3961-3965 -j RETURN
 for l in $LN; do $I -t mangle $1 POSTROUTING -p tcp --dport 443 -m owner --gid-owner 396${l%%:*} -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 29${l%%:*} --queue-bypass; done; }
trap 'trap "" EXIT; net -D 2>/dev/null; kill $J $D 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP
F=--lua-desync=fake:blob=; N=--lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1; V="${F}st:tcp_ts=-10000:repeats=2 ${F}mx:tcp_ts=-10000:repeats=2 $N"
L="--lua-desync=vt_long_hello:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2:blob=mx"; R="--out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1"
for l in $LN; do n=${l%%:*}; case $n in 1) a="$R --payload=tls_client_hello $V";; 2) a="$R:req --payload=tls_client_hello $V";; 3) a="$R:req --payload=tls_client_hello $L";; 4) a="--payload=tls_client_hello $L";; *) a="--payload=tls_client_hello $V";; esac
 $M/bin/nfqws2-arm64 --qnum=29$n --uid=0:3998 --bind-fix4 --lua-init=@$Q/zapret-lib.lua --lua-init=@$Q/zapret-antidpi.lua --lua-init=@$Q/vpn-tether.lua --lua-init=@/data/local/tmp/long.lua --blob=st:@$B/stun.bin --blob=mx:@$B/tls_clienthello_max_ru.bin --filter-tcp=443 $a > $T/q$n 2>&1 & J="$J $!"; done
sleep 0.8; for p in $J; do kill -0 $p 2>/dev/null || { echo "ERR nfqws2 $p не запустился"; tail -n 3 $T/q*; }; done; net -I
tcpdump -i $W -s 100 -w $PC 'tcp port 443 and (host 57.144.74.192 or host 31.13.72.53 or host 157.240.205.63)' >/dev/null 2>&1 & D=$!; sleep 0.4
echo "НАЧАЛО-ОКНО $(date +%T)"; H=scontent-hel3-1.cdninstagram.com; w=""; r=0
while [ $r -lt 4 ]; do r=$((r+1)); for l in $LN; do for a in 57.144.74.192 31.13.72.53 157.240.205.63; do ( echo "$a ${l#*:} $($M/bin/vtgid-arm64 396${l%%:*} -c "curl -sk -o /dev/null -m 5 --resolve $H:443:$a -w '%{http_code}' https://$H/favicon.ico")" >> $T/r ) & w="$w $!"; done; done; sleep 0.7; done; wait $w
awk '{k=$2; n[k]++; a[$1]; m[$1,k]++; if($3!="000"){o[k]++; g[$1,k]++}} END{for(k in n){l="ОК " k " " o[k]+0 "/" n[k] ":"; for(x in a)l=l " " x " " g[x,k]+0 "/" m[x,k]; print l}}' $T/r | sort; echo "КОНЕЦ-ОКНО $(date +%T)"; chmod 644 $PC
