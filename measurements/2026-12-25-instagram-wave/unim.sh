#!/system/bin/sh
# Какой порядок подделок проходит и в волну YOTA, и на строгом Дом.ру: 8 вариантов одновременно к одним адресам. Рабочий обход не трогает:
# очереди 281–288, группы 3971–3978. uni.sh [секунд] [sim] — sim: у чередования первый приём заведомо негодный (сколько стоит переход), rev — начинает с TLS
M=/data/adb/modules/vpn-to-hotspot-usb; IPT="iptables -w 5"; J=""; B=$M/zapret2/blobs; LN="1 2 3 4 5 6 8"; T=/data/local/tmp/uni.$$; mkdir $T || exit 1
P=$(pgrep -f 'nfqws2.*qnum=200' | head -1); [ -n "$P" ] || { echo "ERR обход не запущен"; rm -rf $T; exit 1; }
cat $B/stun.bin $B/tls_clienthello_max_ru.bin > $T/stun_tls.bin; cat $B/tls_clienthello_max_ru.bin $B/stun.bin > $T/tls_stun.bin
XL="$(tr '\0' '\n' < /proc/$P/cmdline | grep -- '--lua-init=')"; XB="--lua-init=@/data/local/tmp/vtalt.lua --blob=b_max:@$B/tls_clienthello_max_ru.bin --blob=b_stun:@$B/stun.bin --blob=b_http:@$B/legacy_default_http.bin --blob=b_st:@$T/stun_tls.bin --blob=b_ts:@$T/tls_stun.bin"
rule() { echo "-p tcp --dport 443 -m owner --gid-owner 397$1 -m mark ! --mark 0x40000000/0x40000000 -m connbytes --connbytes 1:40 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num 28$1 --queue-bypass"; }
nat() { $IPT -t nat $1 OUTPUT $3 -p tcp -m owner --uid-owner 0 --gid-owner $2 -j RETURN; }
acc() { $IPT $1 OUTPUT $3 -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner $2 -j ACCEPT; }
IN='-p tcp --sport 443 --dport 61000:61999 -m connbytes --connbytes 1:15 --connbytes-mode packets --connbytes-dir reply -j NFQUEUE --queue-num 288 --queue-bypass'   # ответы дорожке 8: RST фильтра
off() { trap '' EXIT; $IPT -t mangle -D PREROUTING $IN; for l in $LN; do $IPT -t mangle -D POSTROUTING $(rule $l); nat -D 397$l; acc -D 397$l; done; [ -n "$J" ] && kill $J; rm -rf $T; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP
for l in $LN; do $IPT -t mangle -I POSTROUTING 1 $(rule $l); nat -I 397$l 1; acc -I 397$l 1; done; $IPT -t mangle -I PREROUTING 1 $IN
D=--lua-desync=fake:blob=; F=:fool=fool_nots; TS=:tcp_ts=-10000$F; R=:repeats=2; N=--lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1
up() { l=$1; shift; $M/bin/nfqws2-arm64 --qnum=28$l --uid=0:3998 --bind-fix4 $XL $XB --filter-tcp=443 --filter-l7=tls "$@" >/dev/null 2>&1 & J="$J $!"; }
H=--payload=tls_client_hello
up 1 $H ${D}b_stun$R$TS ${D}b_max$R$TS $N; up 2 $H ${D}b_max$R$TS ${D}b_stun$R$TS $N
up 3 $H --lua-desync=hostfakesplit:host=ya.ru:repeats=4:tcp_ts=-600000$F; up 4 $H ${D}b_http$R$TS ${D}b_max$R$TS $N
up 5 $H ${D}b_st$R$TS ${D}b_max$R$TS $N; up 6 $H ${D}b_ts$R$TS ${D}b_max$R$TS $N
S1=:strategy=1; S2=:strategy=2; [ "$2" = sim ] && A1="--lua-desync=multisplit:pos=1$S1" || A1="${D}b_stun$R$TS$S1 ${D}b_max$R$TS$S1 $N$S1"
[ "$2" = rev ] && A1="${D}b_max$R$TS$S1 ${D}b_stun$R$TS$S1 $N$S1"
Z="${D}b_max$R$TS$S2 ${D}b_stun$R$TS$S2 $N$S2"; [ "$2" = rev ] && Z="${D}b_stun$R$TS$S2 ${D}b_max$R$TS$S2 $N$S2"
up 8 --in-range=-s34228 --out-range=-s34228 --payload=all --lua-desync=circular:key=uni:failure_detector=vt_alt_failure:fails=1:time=300:retrans=2:reset --in-range=x --out-range=-s34228 $H $A1 $Z
sleep 1; for p in $J; do kill -0 $p 2>/dev/null || echo "ERR nfqws2 $p не запустился"; done
ip4() { su 2000 -c "ping -c1 -W2 $1" 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'; }
RD=$(ip4 www.reddit.com); LI=$(ip4 www.linkedin.com); DC=$(ip4 discord.com); RT=$(ip4 rutracker.org); echo "НАЧАЛО $(date '+%d.%m %T') $(grep ^zapret2_strategy= $M/status)"
LP=$((61000 + $$ * 7 % 900)); t0=$(date +%s); while [ $(( $(date +%s)-t0 )) -lt ${1:-40} ]; do w=""; s=$(( $(date +%s)-t0 ))
for t in scontent-hel3-1.cdninstagram.com:31.13.72.53 www.instagram.com:57.144.74.192 i.instagram.com:57.144.74.196 www.facebook.com:57.144.74.128 www.google.com:142.251.150.4 www.reddit.com:$RD; do h=${t%:*}; a=${t#*:}
for g in 1:v6_STUN_первым 2:v6_tls 3:hostfakesplit 4:HTTP_первым 5:STUN+TLS_в_одном 6:TLS+STUN_в_одном 8:чередование; do lp=""; LP=$((LP+16)); [ $LP -gt 61950 ] && LP=61000; [ ${g%%:*} = 8 ] && lp="--local-port $LP-$((LP+15))"
( o=$(su -g 397${g%%:*} -c "curl $lp -sk -m 5 -o /dev/null -w '%{http_code} rc%{exitcode} %{time_total}' --resolve $h:443:$a https://$h/favicon.ico" 2>/dev/null); echo "S ${g#*:} $h:$a $s $o" ) & w="$w $!"; done; done; wait $w; sleep 1; done; echo "КОНЕЦ $(date +%T)"
