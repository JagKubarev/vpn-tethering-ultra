# dd.sh (из uu.sh 29.12) СПИСОК ЦЕЛИ КУДА КРУГОВ — приёмы по 3 рядом + контроль (первая строка списка); очереди 310-313, порты источника 41000-44999
# вид цели: nm — просто запрос; up — отправка $UP байт; hd — запрос с заголовком 6000 Б (весь дальше 4005-го байта потока)
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; Z=$M/zapret2; R0=/data/local/tmp/un; cd $R0 || exit 1; LS=$1; TG=$2; Q=$3; N=$4; D=$R0/w; K=0x08000000/0x08000000
S=arm64; [ -x $M/bin/nfqws2-arm64 ] || S=arm; C=${C:-$(command -v curl || echo $M/bin/curl)}
[ -d $D ] && { echo "стенд уже идёт"; exit 1; }; grep -qE '^ *31[0-3] ' /proc/net/netfilter/nfnetlink_queue && { echo "очередь занята"; exit 1; }
mkdir -p $D
W=$(sed -n "s/^wan=//p" $M/status); I="iptables -w 5 -t mangle"
q() { echo "-p tcp --$1port $((41000+$3*1000)):$((41999+$3*1000)) "; }
rules() { for l in 0 1 2 3; do
 $I $1 POSTROUTING -o $W $(q s d $l) -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $((310+l)) --queue-bypass
 $I $1 PREROUTING -i $W $(q d s $l) -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:15 -j NFQUEUE --queue-num $((310+l)) --queue-bypass; done
 $I $1 VPN_ZAPRET -m connmark --mark $K -j RETURN; $I $1 OUTPUT -p tcp --sport 41000:44999 -m owner --gid-owner 3999 -j CONNMARK --set-xmark $K; }
off() { for f in $D/pid.*; do kill $(cat $f); done; rules -D; rm -rf $D; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; rules -I; chmod 755 $D $R0
head -c ${UP:-20000} /dev/zero | tr '\0' a > up; echo "X-Pad: $(head -c 6000 /dev/zero | tr '\0' b)" > hd; chmod 644 up hd u.lua
b() { echo "--blob=$1:@$Z/blobs/$2.bin"; }
B="--lua-init=@$Z/lua/zapret-lib.lua --lua-init=@$Z/lua/zapret-antidpi.lua --lua-init=@$Z/lua/zapret-auto.lua --lua-init=@$Z/lua/custom_funcs.lua --lua-init=@$Z/lua/vpn-tether.lua --lua-init=@$R0/u.lua $(b tls_max tls_clienthello_max_ru) $(b stun_fake stun) $(b b_http legacy_default_http) $(b tls_4pda tls_clienthello_4pda_to)"
P=$(cat port 2>/dev/null || echo 0); NT=$(wc -l < $TG); ST=$((NT*2))
# hN — заголовки на N байт, строками по 2000: сервер отвечает, только прочитав все
hdr() { [ -s $R0/h$1 ] || { i=0; n=$1; while [ $n -gt 0 ]; do c=2000; [ $n -lt 2000 ] && c=$n; echo "X-P$i: $(head -c $c /dev/zero | tr "\0" b)"; n=$((n-c)); i=$((i+1)); done > $R0/h$1; chmod 644 $R0/h$1; }; }
# pN — короткий запрос, тишина N с, в том же соединении запрос с заголовком 6000 Б; итог: код и новых соединений у каждого
gp() { hdr 6000; s=${3#p}; x=$($M/bin/vtgid-$S 3999 -c "$C -s -k --http1.1 --no-keepalive -m 6 --rate $((3600/s))/h --local-port $2-$(($2+1)) --resolve $4:443:$5 -o /dev/null -w '%{http_code}/%{num_connects} ' https://$4/ --next -s -k --http1.1 --no-keepalive -m 6 --local-port $2-$(($2+1)) --resolve $4:443:$5 -H @$R0/h6000 -o /dev/null -w '%{http_code}/%{num_connects}' https://$4/" </dev/null); echo "$1 $3 $4 $5 $x" >> $Q; }
g() { case $3 in p*) gp "$@"; return;; esac; ip=$5; [ "$ip" = cf ] && ip=104.$((16+RANDOM%4)).$((RANDOM%250)).$((1+RANDOM%250)); u="${7:+--curves $7}"; [ $3 = up ] && u="$u -X POST -H Expect: --data-binary @$R0/up"; case $3 in h[0-9]*) hdr ${3#h}; u="$u -H @$R0/$3";; esac
 x=$($M/bin/vtgid-$S 3999 -c "$C -s -k --http1.1 -m ${TM:-5} --local-port $2-$(($2+1)) --resolve $4:$6:$ip $u -o /dev/null -w '%{http_code} %{time_connect} %{time_appconnect} %{time_total} dl=%{size_download} rq=%{size_request}' https://$4:$6/" </dev/null); echo "$1 $3${7:+/$7} $([ $6 = 443 ] || echo $6:)$4 $ip $x" >> $Q; }
lane() { l=$1; n=$2; k=0; while [ $k -lt $N ]; do p=$((41000+l*1000+(P+k*ST)%960)); c=""; while read v h ip pt cv; do g $n $p $v $h $ip ${pt:-443} $cv & c="$c $!"; p=$((p+2)); sleep ${GAP:-0.1}; done < $TG; wait $c; k=$((k+1)); done; }
echo "# $(date +%T) $($M/bin/vtgid-$S 3998 -c "$C -s -m 6 'http://ip-api.com/line/?fields=as'")" >> $Q
CT=$(head -1 $LS); CT=${CT%%"|"*}
set1() { l=0; w=""; for n in "$CT" "$@"; do a=$(grep -m1 "^$n|" $LS); a=${a#*"|"}; $M/bin/nfqws2-$S --qnum=$((310+l)) --uid=0:3998 --bind-fix4 ${DBG:+--debug=@$R0/log.$n} $B --filter-tcp=1-65535 $a > $D/nq.$l 2>&1 & echo $! > $D/pid.$l; l=$((l+1)); done; sleep 1
 for f in $D/pid.*; do kill -0 $(cat $f) 2>/dev/null || { echo "# nfqws2 упал: $(tail -2 $D/nq.${f##*.})" >> $Q; exit 1; }; done
 l=0; for n in "$CT" "$@"; do lane $l "$n" & w="$w $!"; l=$((l+1)); done; wait $w; for f in $D/pid.*; do l=${f##*.}; e=$(grep -aciE 'error|attempt' $D/nq.$l); [ "$e" = 0 ] || echo "# ошибки в дорожке $l: $(grep -aiE 'error|attempt' $D/nq.$l | head -1)" >> $Q; kill $(cat $f); done 2>/dev/null; rm -f $D/pid.*; P=$(((P+N*ST)%960)); echo $P > port; sleep 2; }
set --; for n in $(tail -n +2 $LS | cut -d'|' -f1); do set -- "$@" $n; [ $# = 3 ] && { set1 "$@"; set --; }; done; [ $# -gt 0 ] && set1 "$@"; echo "# КОНЕЦ" >> $Q
