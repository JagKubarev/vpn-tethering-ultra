# un.sh СПИСОК КУДА КРУГОВ — приёмы по 3 рядом + контроль (первая строка списка); очереди 310-313, порты источника 41000-44999
# вид цели: ip — закрыт по IP (ответ TLS), nm — закрыт по имени (код), up — отправка 20 КБ (код и вся отправка)
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; Z=$M/zapret2; R0=/data/local/tmp/un; Q=$1; HS=$2; D=$R0/w; K=0x08000000/0x08000000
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
B="--lua-init=@$Z/lua/zapret-lib.lua --lua-init=@$Z/lua/zapret-antidpi.lua --lua-init=@$Z/lua/zapret-auto.lua --lua-init=@$Z/lua/custom_funcs.lua --lua-init=@$Z/lua/vpn-tether.lua --lua-init=@$R0/vh.lua --blob=http_fake:@$Z/blobs/legacy_default_http.bin $(b tls_max tls_clienthello_max_ru) $(b stun_fake stun) $(b b_http legacy_default_http) $(b tls_4pda tls_clienthello_4pda_to)"
P=$(cat $R0/port 2>/dev/null || echo 0)
chmod 644 $R0/vh.lua
CONF=$(sh -c '. '$Z'/strategies/vt_soft_crck_v6_long.conf >/dev/null 2>&1; echo "$NFQWS_ARGS"' | tr '\n' ' ')
[ -n "$CONF" ] || { echo "# нет стратегии" >> $Q; exit 1; }
NEW=$(echo "$CONF" | sed 's/--lua-desync=circular:key=vtauto:failure_detector=vt_alt_failure/--lua-desync=vt_hint:key=vtauto --lua-desync=circular:key=vtauto:failure_detector=vt_hint_failure/')
[ "$CONF" = "$NEW" ] && { echo "# замена не вышла" >> $Q; exit 1; }
$M/bin/nfqws2-arm64 --qnum=310 --uid=0:3998 --bind-fix4 $B $CONF > $D/nq.0 2>&1 & echo $! > $D/pid.0
$M/bin/nfqws2-arm64 --qnum=311 --uid=0:3998 --bind-fix4 $B $NEW > $D/nq.1 2>&1 & echo $! > $D/pid.1; sleep 1
for l in 0 1; do kill -0 $(cat $D/pid.$l) 2>/dev/null || { echo "# nfqws2 $l упал: $(tail -2 $D/nq.$l)" >> $Q; exit 1; }; done
echo "# $(date +%T) $($M/bin/vtgid-arm64 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=as'")" >> $Q
one() { t0=$(date +%s%3N); a=1; u=""; [ -n "$UPL" ] && u="-X POST -H Expect: --data-binary @$R0/up20"; while [ $a -le 5 ]; do p=$((41000+$1*1000+(P+$2*5+a-1)%995)); set -- $1 $2 $3 $4 $($M/bin/vtgid-arm64 3999 -c "curl -s -k -m 5 --local-port $p --resolve $3:443:$4 $u -o /dev/null -w '%{http_code} %{size_upload}' https://$3/" </dev/null); x=$5; [ -n "$UPL" ] && [ "${6:-0}" -lt 20000 ] && x=000; [ "$x" != 000 ] && break; a=$((a+1)); done; [ "$x" = 000 ] && a=X; echo "$1 $3 $a $(($(date +%s%3N)-t0))" >> $Q; }
pass() { echo "# $(date +%T) $1" >> $Q; w=""; while read v h ip s; do one 0 $j $h $ip & w="$w $!"; one 1 $j $h $ip & w="$w $!"; j=$((j+1)); sleep 0.6; done < $HS; wait $w; P=$(((P+j*5)%960)); j=0; }
j=0; pass "проход 1"; sleep 330; pass "проход 2, сайты"; UPL=1; pass "проход 2, отправка 20 КБ"; echo $P > $R0/port; echo "# КОНЕЦ" >> $Q
