# mq.sh СПИСОК КУДА КРУГОВ — подделки перед QUIC к 162.159.198.2; живо = рукопожатие дошло (сервер сам закрывает: нет сертификата клиента)
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; Z=$M/zapret2; R0=/data/local/tmp/un; cd $R0; LS=$1; Q=$2; N=$3; D=$R0/w; K=0x08000000/0x08000000
[ -d $D ] && { echo "стенд уже идёт"; exit 1; }; mkdir -p $D
W=$(sed -n "s/^wan=//p" $M/status); I="iptables -w 5 -t mangle"
rules() { for l in 0 1 2 3; do $I $1 POSTROUTING -o $W -p udp --sport $((41000+l*1000)):$((41999+l*1000)) -d 162.159.198.0/23 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $((310+l)) --queue-bypass; done
 $I $1 VPN_ZAPRET -m connmark --mark $K -j RETURN; $I $1 OUTPUT -p udp --sport 41000:44999 -m owner --gid-owner 3998 -j CONNMARK --set-xmark $K; }
off() { for f in $D/pid.*; do kill $(cat $f); done; rules -D; rm -rf $D; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; rules -I
B="--lua-init=@$Z/lua/zapret-lib.lua --lua-init=@$Z/lua/zapret-antidpi.lua --lua-init=@$Z/lua/zapret-auto.lua --lua-init=@$Z/lua/custom_funcs.lua --lua-init=@$Z/lua/vpn-tether.lua"
for b in www_google_com ya_ru ozon_ru vk_com 4pda_to 5ka_ru rutube_ru; do B="$B --blob=q_$b:@$Z/blobs/quic_initial_$b.bin"; done; B="$B --blob=stun:@$Z/blobs/stun.bin"
echo "# $(date +%T) $($M/bin/vtgid-arm64 3998 -c "curl -s -m 5 'http://ip-api.com/line/?fields=as'")" >> $Q
P=$(cat mport 2>/dev/null || echo 0)
g() { x=$($M/bin/vtgid-arm64 3998 -c "$M/bin/curl -sSk --http3-only -m 3 -o /dev/null --local-port $3 -w ' %{http_code}/%{time_appconnect}' --resolve apteka.ru:$2:162.159.198.2 https://apteka.ru:$2/ 2>&1" </dev/null | tr '\n' ' '); case "$x" in *DRAIN*|*" 200/"*|*" 4"??/*) r=1;; *) r=0;; esac; echo "$1 $2 $r $x" >> $Q; }
set4() { l=0; for n in "$@"; do a=$(grep -m1 "^$n|" $LS); a=${a#*"|"}; $M/bin/nfqws2-arm64 --qnum=$((310+l)) --uid=0:3998 --bind-fix4 $B --filter-udp=443,8443,1701 --payload=quic_initial $a > $D/nq.$l 2>&1 & echo $! > $D/pid.$l; l=$((l+1)); done; sleep 0.7
 k=0; while [ $k -lt $N ]; do c=""; for pt in 8443 443 1701; do l=0; for n in "$@"; do g $n $pt $((41000+l*1000+P%990)) & c="$c $!"; l=$((l+1)); done; P=$((P+1)); done; wait $c; k=$((k+1)); done
 for f in $D/pid.*; do kill -0 $(cat $f) || echo "# упал $(tail -1 $D/nq.${f##*.})" >> $Q; kill $(cat $f); done 2>/dev/null; rm -f $D/pid.*; echo $P > mport; }
set --; for n in $(cut -d'|' -f1 $LS); do set -- "$@" $n; [ $# = 4 ] && { set4 "$@"; set --; }; done; [ $# -gt 0 ] && set4 "$@"
echo "1701 без подделки: $($M/bin/vtgid-arm64 3998 -c "$M/bin/curl -sSk --http3-only -m 3 -o /dev/null --resolve apteka.ru:1701:162.159.198.2 https://apteka.ru:1701/ 2>&1")" | sed 's/^/# /' >> $Q
