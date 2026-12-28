# un.sh СПИСОК КУДА КРУГОВ — приёмы по 3 рядом + контроль (первая строка списка); очереди 310-313, порты источника 41000-44999
# вид цели: ip — закрыт по IP (ответ TLS), nm — закрыт по имени (код), up — отправка 20 КБ (код и вся отправка)
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; Z=$M/zapret2; R0=/data/local/tmp/un; LS=$1; Q=$2; N=$3; D=$R0/w; K=0x08000000/0x08000000
[ -d $D ] && { echo "стенд уже идёт"; exit 1; }; mkdir -p $D
W=$(sed -n "s/^wan=//p" $M/status); I="iptables -w 5 -t mangle"
q() { echo "-p tcp --$1port $((41000+$3*1000)):$((41999+$3*1000)) --$2port 443"; }
rules() { for l in 0 1 2 3; do
 $I $1 POSTROUTING -o $W $(q s d $l) -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $((310+l)) --queue-bypass
 $I $1 PREROUTING -i $W $(q d s $l) -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:15 -j NFQUEUE --queue-num $((310+l)) --queue-bypass; done
 $I $1 VPN_ZAPRET -m connmark --mark $K -j RETURN; $I $1 OUTPUT -p tcp --sport 41000:44999 -m owner --gid-owner 3999 -j CONNMARK --set-xmark $K; }
off() { for f in $D/pid.*; do kill $(cat $f); done; rules -D; rm -rf $D; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; rules -I; chmod 755 $D
head -c 20000 /dev/zero | tr '\0' a > $R0/up20; chmod 755 $R0; chmod 644 $R0/up20
b() { echo "--blob=$1:@$Z/blobs/$2.bin"; }
B="--lua-init=@$Z/lua/zapret-lib.lua --lua-init=@$Z/lua/zapret-antidpi.lua --lua-init=@$Z/lua/zapret-auto.lua --lua-init=@$Z/lua/custom_funcs.lua --lua-init=@$Z/lua/vpn-tether.lua $(b tls_max tls_clienthello_max_ru) $(b stun_fake stun) $(b b_http legacy_default_http) $(b tls_4pda tls_clienthello_4pda_to)"
P=$(cat $R0/port 2>/dev/null || echo 0)
g() { x=$($M/bin/vtgid-arm64 3999 -c "/data/local/tmp/un/gx get ${4%%/*} $5 /${4#*/} $2" </dev/null 2>&1); echo "$1|${4%%/*}|$k|$x" >> $Q; }
lane() { l=$1; n=$2; k=0; while [ $k -lt $N ]; do p=$((41000+l*1000+(P+k*64)%960)); c=""; while read v h ip s; do g $n $p $v $h $ip & c="$c $!"; p=$((p+4)); sleep 0.05; done < $R0/tg; wait $c; k=$((k+1)); done; }
echo "# $(date +%T) $($M/bin/vtgid-arm64 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=as'")" >> $Q
CT=$(head -1 $LS); CT=${CT%%"|"*}
B="$B --blob=http_fake:@$Z/blobs/legacy_default_http.bin --blob=tls_google:@$Z/blobs/tls_clienthello_www_google_com.bin"; OL=$B; NW=$(echo "$B" | sed "s#@$Z/lua/vpn-tether.lua#@$R0/vpn-tether.lua#")
LS1="$I"; DR="INPUT -i $W -p tcp --sport 443 --dport 41000:44999 -m statistic --mode random --probability 0.$LOSS -j DROP"
[ "$LOSS" -gt 0 ] && { $I -I $DR; trap "$I -D $DR; off" EXIT; }
l=0; for f in старый freeze3; do X=$NW; F=":key=vtauto:freeze=3"; [ $f = старый ] && { X=$OL; F=""; }
$M/bin/nfqws2-arm64 --qnum=$((310+l)) --uid=0:3998 --bind-fix4 --debug=@$R0/log.$l $X --lua-init=@$R0/force.lua $(sed "s/vt_long_reset /vt_long_reset$F /" $R0/args) > $D/nq.$l 2>&1 & echo $! > $D/pid.$l
rm -f so.$l; $M/bin/vtgid-arm64 3999 -c "/data/local/tmp/un/gx socks $((28180+l)) $((41000+l*1000)) /data/local/tmp/un/so.$l" </dev/null >$D/sk.$l 2>&1 & l=$((l+1)); done; sleep 1; echo ГОТОВ; cat $D/sk.*; sleep $N; pkill -f "gx socks"
for l in 0 1; do echo "# дорожка $l: замираний $(grep -ac 'froze on' $R0/log.$l), сбросов $(grep -acE 'vt_long_reset.*RST' $R0/log.$l), ошибок $(grep -acE 'attempt to|LUA ERROR' $R0/log.$l)"; grep -a "froze on" $R0/log.$l; done
