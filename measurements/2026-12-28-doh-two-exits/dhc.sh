# dh.sh СПИСОК КУДА ПОВТОРОВ ЦЕЛЬ… (имя=адрес) — приёмы к DoH, 3 дорожки; свои очереди 310-312, порты источника 41000-44999 без повторов
M=/data/adb/modules/vpn-to-hotspot-usb; Z=$M/zapret2; LS=$1; Q=$2; N=$3; shift 3; TG="$*"; D=/data/local/tmp/dh/w; K=0x08000000/0x08000000
[ -d $D ] && { echo "стенд уже идёт"; exit 1; }; mkdir -p $D
W=$(sed -n "s/^wan=//p" $M/status); I="iptables -w 5 -t mangle"
q() { echo "-p tcp --$1port $((41000+$3*1000)):$((41999+$3*1000)) --$2port 443"; }
rules() { for l in 0 1 2; do
 $I $1 POSTROUTING -o $W $(q s d $l) -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $((310+l)) --queue-bypass
 $I $1 PREROUTING -i $W $(q d s $l) -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:15 -j NFQUEUE --queue-num $((310+l)) --queue-bypass; done
 $I $1 VPN_ZAPRET -m connmark --mark $K -j RETURN; $I $1 OUTPUT -p tcp --sport 41000:44999 -m owner --gid-owner 3999 -j CONNMARK --set-xmark $K; }
off() { for f in $D/pid.*; do kill $(cat $f); done; rules -D; rm -rf $D; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; rules -I; chmod 755 $D
b() { echo "--blob=$1:@$Z/blobs/$2.bin"; }
B="--lua-init=@$Z/lua/zapret-lib.lua --lua-init=@$Z/lua/zapret-antidpi.lua --lua-init=@$Z/lua/zapret-auto.lua --lua-init=@$Z/lua/custom_funcs.lua --lua-init=@$Z/lua/vpn-tether.lua $(b tls_max tls_clienthello_max_ru) $(b stun_fake stun) $(b b_http legacy_default_http)"
X='dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE'
g() { x=$($M/bin/vtgid-arm64 3999 -c "curl -s -k -m 5 --no-alpn --local-port $3-$(($3+3)) --resolve ${2%%/*}:443:${2#*=} -H 'accept: application/dns-message' -o /dev/null -w '%{http_code} %{time_connect} %{time_appconnect} %{time_total} %{errormsg}' 'https://${2%%=*}?$X'"); echo "$1 $2 $x" >> $Q; }
P0=0; : > $Q
lane() { l=$1; n=$2; k=0; p=$((41000+l*1000+P0)); while [ $k -lt $N ]; do w2=""; c=0; for t in $TG; do g $n $t $p & w2="$w2 $!"; p=$((p+4)); c=$((c+1)); [ $((c%16)) = 0 ] && { wait $w2; w2=""; }; done; wait $w2; k=$((k+1)); done; }
set1() { l=0; for n in "$@"; do a=$(grep -m1 "^$n|" $LS); a=${a#*"|"}; $M/bin/nfqws2-arm64 --qnum=$((310+l)) --uid=0:3998 --bind-fix4 $B --filter-tcp=443 --payload=tls_client_hello $a > $D/nq.$l 2>&1 & echo $! > $D/pid.$l; l=$((l+1)); done; sleep 1; l=0; w=""
 for f in $D/pid.*; do kill -0 $(cat $f) 2>/dev/null || { echo "nfqws2 упал: $(tail -2 $D/nq.${f##*.})" >> $Q; exit 1; }; done
 for n in "$@"; do lane $l $n & w="$w $!"; l=$((l+1)); done; wait $w; for f in $D/pid.*; do kill $(cat $f); done 2>/dev/null; rm -f $D/pid.*; sleep 0.3; }
lane 3 без & w0=$!
R=""; for n in $(cut -d'|' -f1 $LS); do R="$R $n"; set -- $R; [ $# = 3 ] && { set1 $R; P0=$((P0+N*4*$(echo $TG | wc -w))); R=""; }; done; wait $w0; echo КОНЕЦ >> $Q
