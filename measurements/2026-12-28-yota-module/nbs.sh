# ub.sh СПИСОК КУДА — приёмы из списка, 3 дорожки одновременно; свои очереди 310-312, только порты источника 41000-43999
M=/data/adb/modules/vpn-to-hotspot-usb; Z=$M/zapret2; LS=$1; Q=$2; D=/data/local/tmp/ubt; K=0x08000000/0x08000000
[ -d $D ] && { echo "стенд уже идёт"; exit 1; }; mkdir -p $D
sc() { p=$(cat /data/local/tmp/vpn_tether_zscan.pid 2>/dev/null); [ -n "$p" ] && kill -0 $p 2>/dev/null; }
W=$(sed -n "s/^wan=//p" $M/status); I="iptables -w 5 -t mangle"; SP="--sport 41000:43999"
q() { echo "-p tcp --$1port $((41000+$3*1000)):$((41999+$3*1000)) --$2port 443"; }
rules() { for l in 0 1 2; do
 $I $1 POSTROUTING -o $W $(q s d $l) -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $((310+l)) --queue-bypass
 $I $1 PREROUTING -i $W $(q d s $l) -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:15 -j NFQUEUE --queue-num $((310+l)) --queue-bypass; done
 $I $1 VPN_ZAPRET -m connmark --mark $K -j RETURN; $I $1 OUTPUT -p tcp $SP -m owner --gid-owner 3999 -j CONNMARK --set-xmark $K; }
off() { for f in $D/pid.*; do kill $(cat $f); done; rules -D; rm -rf $D; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; rules -I
cat $Z/blobs/stun.bin $Z/blobs/tls_clienthello_max_ru.bin > $D/st.bin; chmod -R a+rX $D
b() { echo "--blob=$1:@$Z/blobs/$2.bin"; }
B="--lua-init=@$Z/lua/zapret-lib.lua --lua-init=@$Z/lua/zapret-antidpi.lua --lua-init=@$Z/lua/zapret-auto.lua --lua-init=@$Z/lua/custom_funcs.lua --lua-init=@$Z/lua/vpn-tether.lua $(b tls_max tls_clienthello_max_ru) $(b stun_fake stun) $(b stun2 stun2) $(b tls_4pda tls_clienthello_4pda_to) $(b tls_5ka tls_clienthello_5ka_ru) $(b tls_sferum tls_clienthello_www_sferum_ru) $(b tls_sochi tls_clienthello_sochi_park) $(b tls_retext tls_clienthello_retext_ai) $(b b_http legacy_default_http) --blob=b_st:@$D/st.bin $(b teamsp tls_clienthello_teamspeak_com_full) --blob=r_max:@/data/local/tmp/nb/real_max_ru.bin --blob=r_web:@/data/local/tmp/nb/real_web_max_ru.bin --blob=r_www:@/data/local/tmp/nb/real_www_max_ru.bin --blob=h_max:@/data/local/tmp/nb/nb.http"

: > $Q
g() { x=$($M/bin/vtgid-arm64 3999 -c "curl -s -k -m 7 --local-port $3 --resolve $4:443:$5 -o /dev/null -w '%{http_code} %{time_appconnect} %{time_starttransfer} %{time_total} %{size_download}' https://$4/$6"); echo "$1 $4 $x" >> $Q; }
set1() { l=0; for n in "$@"; do a=$(grep -m1 "^$n|" $LS); a=${a#*"|"}; $M/bin/nfqws2-arm64 --qnum=$((310+l)) --uid=0:3998 --bind-fix4 $B --filter-tcp=443 --payload=tls_client_hello $a > $D/nq.$l 2>&1 & echo $! > $D/pid.$l; l=$((l+1)); sleep 0.5; done
 k=0; while [ $k -lt 3 ]; do w=""; l=0; for n in "$@" без; do [ "$n" = без ] && b=45000 || b=$((41000+l*1000)); [ "$n" = без ] && b=$((41900))
  if [ "$n" = без ]; then P1="--local-port 46000-46900"; fi
  p=$((41000+l*1000+R*200+k*20)); [ "$n" = без ] && p=$((46000+R*200+k*20))
  g $n cf $p-$((p+8)) cdnjs.cloudflare.com $CF ajax/libs/three.js/r128/three.js & w="$w $!"; l=$((l+1)); done; wait $w;  k=$((k+1)); done
 for f in $D/pid.*; do kill $(cat $f); done 2>/dev/null; rm -f $D/pid.*; sleep 0.5; }
$I -I OUTPUT -p tcp --sport 46000:46999 -m owner --gid-owner 3999 -j CONNMARK --set-xmark $K
cd /data/local/tmp; CF=$(ping -c1 -W1 cdnjs.cloudflare.com | grep -oE "\([0-9.]+\)" | head -1 | tr -d "()"); [ -n "$CF" ] || CF=104.17.24.14; R=0; grep -v '^без_обхода' $LS | cut -d'|' -f1 | awk -v s="$3" '{ a[NR]=$0 } END { srand(s); for (i=NR;i>1;i--) { j=int(rand()*i)+1; t=a[i]; a[i]=a[j]; a[j]=t }; while (NR%3) a[++NR]=a[1]; for (i=1;i<=NR;i+=3) print a[i], a[i+1], a[i+2] }' > $D/sets
exec 6< $D/sets; while read -r x <&6; do set1 $x; R=$(((R+1)%5)); done
$I -D OUTPUT -p tcp --sport 46000:46999 -m owner --gid-owner 3999 -j CONNMARK --set-xmark $K
