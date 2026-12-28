# un.sh СПИСОК КУДА КРУГОВ — приёмы по 3 рядом + контроль (первая строка списка); очереди 310-313, порты источника 41000-44999
# вид цели: ip — закрыт по IP (ответ TLS), nm — закрыт по имени (код), up — отправка 20 КБ (код и вся отправка)
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; Z=$M/zapret2; R0=/data/local/tmp/un; Q=$1; D=$R0/w; K=0x08000000/0x08000000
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
PF=$P
g() { x=$($M/bin/vtgid-arm64 3999 -c "curl -s -k -m $4 --local-port $2 --resolve $3:443:104.$((16+RANDOM%4)).$((RANDOM%250)).$((1+RANDOM%250)) -o /dev/null -w '%{http_code}' https://$3/" </dev/null); [ "$x" != 000 ] && echo 1 >> $D/$1 || echo 0 >> $D/$1; }
np() { eval "c=\${C$1:-0}; C$1=$((${c:-0}+1))"; eval "c=\$C$1"; PT=$((41000+$1*1000+(PF+c)%990)); }
probe() { rm -f $D/a $D/b; w=""; for h in discord.com x.com rutracker.org; do np 0; g a $PT $h 2 & w="$w $!"; np 2; g b $PT $h 2 & w="$w $!"; done; wait $w; pa=$(tr -d '\n' < $D/a); pb=$(tr -d '\n' < $D/b); echo "$(date +%T) $1 П1=$pa П3=$pb" >> $Q; }
load() { rm -f $D/c; w=""; j=0; while [ $j -lt $2 ]; do for h in discord.com x.com rutracker.org medium.com patreon.com; do np $1; g c $PT $h 2 & w="$w $!"; j=$((j+1)); sleep 0.08; done; done; wait $w; echo "$(date +%T) нагрузка дорожка $1 $2 шт., открылось $(grep -c 1 $D/c)" >> $Q; }
calm() { k=0; ok=0; while [ $k -lt 60 ]; do probe "жду"; case "$pa" in 111) ok=$((ok+1));; *) ok=0;; esac; [ $ok = 3 ] && return; k=$((k+1)); sleep 5; done; }
l=0; for n in П1 П2 П3; do a=$(grep -m1 "^$n|" $R0/l3); a=${a#*"|"}; $M/bin/nfqws2-arm64 --qnum=$((310+l)) --uid=0:3998 --bind-fix4 $B --filter-tcp=443 $a > $D/nq.$l 2>&1 & echo $! > $D/pid.$l; l=$((l+1)); done; sleep 1
echo "# $(date +%T) $($M/bin/vtgid-arm64 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=as'")" >> $Q
probe до; k=1; while [ $k -le ${DOSES:-6} ]; do load 3 15; sleep 2; probe "доза $k"; case "$pa" in 000) break;; esac; k=$((k+1)); done; echo $(((PF+300)%960)) > $R0/port; echo "# КОНЕЦ" >> $Q
