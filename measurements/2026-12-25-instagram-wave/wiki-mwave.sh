#!/system/bin/sh
# Чем пробить волну Meta: восемь приёмов разом к трём адресам, свои копии nfqws2 (очереди 281–288, группы 3971–3978); рабочий обход не трогает. mwave.sh [секунд]
M=/data/adb/modules/vpn-to-hotspot-usb; IPT="iptables -w 5"; J=""; B=$M/zapret2/blobs; LN="1 2 3 4 5 6 7 8"
P=$(pgrep -f 'nfqws2.*qnum=200' | head -1); [ -n "$P" ] || { echo "ERR обход не запущен"; exit 1; }
XL="$(tr '\0' '\n' < /proc/$P/cmdline | grep -- '--lua-init=')"; XB="--blob=b_max:@$B/tls_clienthello_max_ru.bin --blob=b_stun:@$B/stun.bin --blob=b_q:@$B/quic_initial_www_google_com.bin"
pr() { case $1 in 7|8) echo udp;; *) echo tcp;; esac; }
rule() { case $1 in 3) c="";; *) c="-m connbytes --connbytes 1:60 --connbytes-mode packets --connbytes-dir original";; esac; echo "-p $(pr $1) --dport 443 -m owner --gid-owner 397$1 -m mark ! --mark 0x40000000/0x40000000 $c -j NFQUEUE --queue-num 28$1 --queue-bypass"; }
O="-m owner --uid-owner 0 --gid-owner"; adg() { $IPT -t nat $1 OUTPUT $O 397$2 -j RETURN; $IPT $1 OUTPUT $O 397$2 -p $(pr $2) --dport 443 -j ACCEPT; }
off() { trap '' EXIT; for l in $LN; do $IPT -t mangle -D POSTROUTING $(rule $l); adg -D $l; done; [ -n "$J" ] && kill $J; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP
for l in $LN; do $IPT -t mangle -I POSTROUTING 1 $(rule $l); adg -I $l; done
D=--lua-desync=fake:blob=; F=:fool=fool_nots; TS=:tcp_ts=-10000$F; N=--lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1; H=--payload=tls_client_hello
W="--out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1"
up() { l=$1; shift; $M/bin/nfqws2-arm64 --qnum=28$l --uid=0:3998 --bind-fix4 $XL $XB "$@" >/dev/null 2>&1 & J="$J $!"; }
T="--filter-tcp=443"; Q="--filter-udp=443 --filter-l7=quic --payload=quic_initial"
up 1 $T $H ${D}b_stun:repeats=2$TS ${D}b_max:repeats=2$TS $N
up 2 $T $H --lua-desync=rst:ip_ttl=8:repeats=3 --lua-desync=rst:ip_ttl=8:rstack:repeats=2 ${D}b_stun:repeats=2$TS ${D}b_max:repeats=2$TS $N   # фильтр забывает поток
up 3 $T $W $H ${D}b_stun:repeats=2$TS ${D}b_max:repeats=2$TS $N
up 4 $T $H ${D}b_stun:repeats=16$TS ${D}b_max:repeats=2$TS $N
up 5 $T $H ${D}0x00000000:repeats=30$TS ${D}b_max:repeats=2$TS $N
up 6 $T --payload=empty --lua-desync=syndata $H ${D}b_stun:repeats=2$TS ${D}b_max:repeats=2$TS $N
up 7 $Q ${D}b_q:ip_ttl=18:repeats=40
up 8 $Q ${D}b_stun:ip_ttl=18:repeats=30 ${D}b_q:ip_ttl=18:repeats=16
sleep 1; for p in $J; do kill -0 $p 2>/dev/null || echo "ERR nfqws2 $p не запустился"; done
ip4() { ping -c1 -W2 $1 2>/dev/null | sed -n "1s/^PING [^(]*(\([0-9.]*\)).*/\1/p"; }; HN=ru.wikipedia.org; WI=$(ip4 $HN); echo "НАЧАЛО $(date '+%d.%m %T')"; t0=$(date +%s)
while s=$(( $(date +%s)-t0 )); [ $s -lt ${1:-40} ]; do w=""; for a in $WI 185.15.59.224 198.35.26.96; do
for g in 1:v6 2:RST_ttl8 3:окно+v6 4:STUN_x16 5:мусор_x30 6:данные_в_SYN 7:QUIC_x40 8:QUIC_STUN30+16; do [ ${g%%:*} -ge 7 ] && x=--http3-only || x=""
( o=$($M/bin/vtgid-arm64 397${g%%:*} -c "$M/bin/curl $x -sk -m 5 -o /dev/null -w '%{http_code} rc%{exitcode} %{time_total}' --resolve $HN:443:$a https://$HN/robots.txt" 2>/dev/null); echo "S ${g#*:} $a:x $s $o" ) & w="$w $!"; done
( o=$($M/bin/vtgid-arm64 3983 -c "$M/bin/curl -s -m 5 -o /dev/null -w '%{http_code} rc%{exitcode} %{time_total}' --resolve $HN:443:$a http://$HN:443/robots.txt" 2>/dev/null); echo "S HTTP_на_443 $a:x $s $o" ) & w="$w $!"; done; wait $w; sleep 1; done; echo "КОНЕЦ $(date +%T)"
