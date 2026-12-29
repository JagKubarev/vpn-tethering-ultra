# fz.sh КУДА ЗАХОДОВ [ИМЕНА] — 4 дорожки разом: v6_long с приёма 2 (старая, новая), службы с приёма 3 (старая, новая)
# заход = три запроса по одному соединению (gx get), заходы к сайту подряд, как повторы браузера. Очереди 310-313, порты 41000-44999
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; Z=$M/zapret2; R0=/data/local/tmp/un; Q=$1; N=$2; TL=${3:-$R0/tg}; TS=${4:-$TL}; S3=${5:-3}; PR=$R0/port; D=$R0/w; K=0x08000000/0x08000000
[ -d $D ] && { echo "стенд уже идёт"; exit 1; }; mkdir -p $D
W=$(sed -n "s/^wan=//p" $M/status); I="iptables -w 5 -t mangle"
q() { echo "-p tcp --$1port $((41000+$3*1000)):$((41999+$3*1000)) --$2port 443"; }
rules() { for l in 0 1 2 3; do
 $I $1 POSTROUTING -o $W $(q s d $l) -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $((310+l)) --queue-bypass
 $I $1 PREROUTING -i $W $(q d s $l) -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:15 -j NFQUEUE --queue-num $((310+l)) --queue-bypass; done
 $I $1 VPN_ZAPRET -m connmark --mark $K -j RETURN; $I $1 OUTPUT -p tcp --sport 41000:44999 -m owner --gid-owner 3999 -j CONNMARK --set-xmark $K; }
off() { for f in $D/pid.*; do kill $(cat $f); done; rules -D; rm -rf $D; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; rules -I; chmod 755 $D
b() { echo "--blob=$1:@$Z/blobs/$2.bin"; }
A="--lua-init=@$Z/lua/zapret-lib.lua --lua-init=@$Z/lua/zapret-antidpi.lua --lua-init=@$Z/lua/zapret-auto.lua --lua-init=@$Z/lua/custom_funcs.lua"
B="$(b tls_max tls_clienthello_max_ru) $(b stun_fake stun) $(b http_fake legacy_default_http) $(b tls_google tls_clienthello_www_google_com) $(b vt_v6_max tls_clienthello_max_ru) $(b vt_v6_stun stun) $(b vt_v6_http legacy_default_http)"
OL="--lua-init=@$R0/old.lua"; NW="--lua-init=@$R0/vpn-tether.lua"
for s in 1 2 3; do sed "s/nstrategy = 3/nstrategy = $s/" $R0/force.lua > $R0/force$s.lua; [ $s = 3 ] || sed "s/nstrategy = 3/nstrategy = $s/" $R0/force3s.lua > $R0/force${s}s.lua; done; chmod 644 $R0/*.lua
nq() { l=$1; shift; rm -f $R0/log.$l; $M/bin/nfqws2-arm64 --qnum=$((310+l)) --uid=0:3998 --bind-fix4 --debug=@$R0/log.$l $A "$@" > $D/nq.$l 2>&1 & echo $! > $D/pid.$l; }
F=$(sed "s/vt_long_reset /vt_long_reset:key=vtauto:freeze=3 /" $R0/args)
nq 0 $OL --lua-init=@$R0/force2.lua $B $F; nq 1 $NW --lua-init=@$R0/force2.lua $B $F
nq 2 $OL --lua-init=@$R0/force${S3}s.lua $B --filter-tcp=443 $(cat $R0/svc.old); nq 3 $NW --lua-init=@$R0/force$S3.lua $B --filter-tcp=443 $(cat $R0/svc.new)
sleep 1; for l in 0 1 2 3; do kill -0 $(cat $D/pid.$l) || { tail -3 $D/nq.$l; exit 1; }; done
echo "# $(date +%T) $($M/bin/vtgid-arm64 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=as'")" >> $Q
P=$(cat $R0/port 2>/dev/null || echo 0)
site() { k=0; while [ $k -lt $N ]; do x=$($M/bin/vtgid-arm64 3999 -c "$R0/gx get $3 $4 $5 $(($2+k))" </dev/null 2>&1); echo "$1|$3|$k|$x" >> $Q; k=$((k+1)); done; }
l=0; w=""; for n in long-старая long-новая служба-старая служба-новая; do
 [ $l -lt 2 ] && T=$TL || T=$TS
 ( p=$((41000+l*1000+P%900)); c=""; while read h ip s; do site $n $p $h $ip $s & c="$c $!"; p=$((p+N)); sleep 0.4; done < $T; wait $c ) & w="$w $!"; l=$((l+1)); done; wait $w
P=$(((P+N*$(wc -l < $T))%900)); echo $P > $R0/port
for l in 0 1 2 3; do echo "# дорожка $l: замираний $(grep -ac 'froze on' $R0/log.$l), сбросов $(grep -acE 'vt_long_reset.*RST' $R0/log.$l), ошибок $(grep -acE 'attempt to|LUA ERROR' $R0/log.$l)" >> $Q; done
