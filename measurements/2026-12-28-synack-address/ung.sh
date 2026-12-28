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
B="--lua-init=@$Z/lua/zapret-lib.lua --lua-init=@$Z/lua/zapret-antidpi.lua --lua-init=@$Z/lua/zapret-auto.lua --lua-init=@$Z/lua/custom_funcs.lua --lua-init=@$Z/lua/vpn-tether.lua $(b tls_max tls_clienthello_max_ru) $(b stun_fake stun) $(b gg tls_clienthello_www_google_com) $(b b_http legacy_default_http) $(b tls_4pda tls_clienthello_4pda_to)"
P=$(cat $R0/port 2>/dev/null || echo 0)
g() { ip=$5; [ "$ip" = cf ] && ip=104.$((16+RANDOM%4)).$((RANDOM%250)).$((1+RANDOM%250)); u=""; [ $3 = up ] && u="-X POST -H Expect: --data-binary @$R0/up20"
 x=$($M/bin/vtgid-arm64 3999 -c "curl -s -k -m 4 --local-port $2-$(($2+3)) --resolve $4:443:$ip $u -o /dev/null -w '%{http_code} %{time_connect} %{time_appconnect} %{size_upload}' https://$4/" </dev/null); echo "$1 $3 $4 $x" >> $Q; }
lane() { l=$1; n=$2; k=0; while [ $k -lt $N ]; do p=$((41000+l*1000+(P+k*48)%960)); c=""; while read v h ip s; do g $n $p $v $h $ip & c="$c $!"; p=$((p+4)); sleep 0.05; done < $R0/tg${CH:+.$k}; wait $c; k=$((k+1)); done; }
echo "# $(date +%T) $($M/bin/vtgid-arm64 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=as'")" >> $Q
CT=$(head -1 $LS); CT=${CT%%"|"*}
set1() { l=0; w=""; for n in "$CT" "$@"; do a=$(grep -m1 "^$n|" $LS); a=${a#*"|"}; $M/bin/nfqws2-arm64 --qnum=$((310+l)) --uid=0:3998 --bind-fix4 $B --filter-tcp=443 $a > $D/nq.$l 2>&1 & echo $! > $D/pid.$l; l=$((l+1)); done; sleep 1
 for f in $D/pid.*; do kill -0 $(cat $f) 2>/dev/null || { echo "# nfqws2 упал: $(tail -2 $D/nq.${f##*.})" >> $Q; exit 1; }; done
 l=0; for n in "$CT" "$@"; do lane $l "$n" & w="$w $!"; l=$((l+1)); done; wait $w; for f in $D/pid.*; do kill $(cat $f); done 2>/dev/null; rm -f $D/pid.*; P=$(((P+N*48)%960)); echo $P > $R0/port; sleep 4; }
set --; for n in $(tail -n +2 $LS | cut -d'|' -f1); do set -- "$@" $n; [ $# = 3 ] && { set1 "$@"; set --; }; done; [ $# -gt 0 ] && set1 "$@"; echo "# КОНЕЦ" >> $Q
