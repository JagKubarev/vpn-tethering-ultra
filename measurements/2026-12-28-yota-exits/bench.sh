# ub.sh СПИСОК КУДА — приёмы из списка, 3 дорожки одновременно; свои очереди 310-312, только порты источника 41000-43999
M=/data/adb/modules/vpn-to-hotspot-usb; Z=$M/zapret2; L=$1; O=$2; D=/data/local/tmp/ubt; K=0x08000000/0x08000000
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
B="--lua-init=@$Z/lua/zapret-lib.lua --lua-init=@$Z/lua/zapret-antidpi.lua --lua-init=@$Z/lua/zapret-auto.lua --lua-init=@$Z/lua/custom_funcs.lua --lua-init=@$Z/lua/vpn-tether.lua $(b tls_max tls_clienthello_max_ru) $(b stun_fake stun) $(b stun2 stun2) $(b tls_4pda tls_clienthello_4pda_to) $(b tls_5ka tls_clienthello_5ka_ru) $(b tls_sferum tls_clienthello_www_sferum_ru) $(b tls_sochi tls_clienthello_sochi_park) $(b tls_retext tls_clienthello_retext_ai) $(b b_http legacy_default_http) --blob=b_st:@$D/st.bin"
one() { l=$1; n=${2%%"|"*}; a=${2#*"|"}; P=""
 if [ -n "$a" ]; then $M/bin/nfqws2-arm64 --qnum=$((310+l)) --uid=0:3998 --bind-fix4 $B --filter-tcp=443 --payload=tls_client_hello $a > $D/nq.$l 2>&1 & P=$!; echo $P > $D/pid.$l
 i=0; while ! grep -q "^ *$((310+l)) " /proc/net/netfilter/nfnetlink_queue && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done; sleep 0.2; kill -0 $P 2>/dev/null || { echo "$n НЕ_ВСТАЛ $(tail -1 $D/nq.$l | cut -c1-150)" >> $O; return; }; fi
 IPF=/data/local/tmp/ub.ip; case "$n" in *~) IPF=/data/local/tmp/ub.old;; esac; j=0; c=""; while read h ip s; do for k in $KK; do case "$ip:$n" in cf:*) ip2=104.$((16+RANDOM%4)).$((RANDOM%250)).$((1+RANDOM%250));; *) ip2=$ip;; esac; ( x=$($M/bin/vtgid-arm64 3999 -c "${UBC:-curl} -s -k -m ${TM:-3} --local-port $((41000+l*1000+j*90+k*28))-$((41027+l*1000+j*90+k*28)) --resolve $h:443:$ip2 $UP -o /dev/null -w '%{http_code} %{time_connect} %{size_upload}' https://$h/" </dev/null); echo "$x" > $D/o.$l.$j.$k ) & c="$c $!"; sleep 0.03; done; j=$((j+1)); done < $IPF; wait $c
 r=""; sy=0; e=0; while [ $e -lt $j ]; do g=0; for k in $KK; do read x y z < $D/o.$l.$e.$k; [ -n "$UP" ] && [ "${z:-0}" -lt 60000 ] && x=000; [ "$x" != 000 ] && g=$((g+1)); [ "$y" = 0.000000 ] && sy=$((sy+1)); done; r="$r $g"; e=$((e+1)); done
 echo "$n$r SYN$sy ош$([ -n "$P" ] && grep -ciE 'error' $D/nq.$l) $(date +%T)" >> $O; [ -n "$P" ] && { kill $P; wait $P 2>/dev/null; }; rm -f $D/pid.$l; }
KK="1 2"; [ -n "$UP" ] && { head -c 60000 /dev/zero | tr "\0" a > /data/local/tmp/ubup; chmod 644 /data/local/tmp/ubup; }; [ -n "$BIG" ] && { cp $M/bin/curl /data/local/tmp/ubcurl; chmod 755 /data/local/tmp/ubcurl; UBC=/data/local/tmp/ubcurl; }; CT=$(grep -m1 "^о-приём2|" /data/local/tmp/ub.list); RO=$O; O=$D/round
while sc; do sleep 2; done
rnd() { : > $O; one 0 "$CT" & a=$!; one 1 "$1" & a="$a $!"; [ -n "$2" ] && { one 2 "$2" & a="$a $!"; }; wait $a; set -- $(grep "^о-приём2 " $O); ok=$(($2+$3+$4+$5+$6)); }
rest() { [ -n "$NR" ] && return; i=0; while [ $i -lt 4 ]; do sleep 12; : > $O; ( one 0 "$CT" ); set -- $(cat $O); ok=$(($2+$3+$4+$5+$6)); i=$((i+1)); [ $ok -ge 9 ] && break; done; echo "# штраф, отдых $((i*12)) с, контроль $ok/10" >> $RO; [ $ok -lt 7 ] && { NR=1; echo "# контроль тут не работает — дальше без пауз" >> $RO; }; }
echo "# $(date +%T) $(grep -m1 . /data/local/tmp/ub.exit)" >> $RO
exec 5< $L; while read -r x <&5; do read -r y <&5 || y=""; rnd "$x" "$y"; if [ $ok -lt 7 ] && [ -z "$NR" ]; then echo "# просел контроль $ok/10 на: ${x%%"|"*} ${y%%"|"*}" >> $RO; rest; rnd "$x" "$y"; fi; sed "s/^о-приём2 /@ /" $O >> $RO; [ $ok -lt 7 ] && rest; done
sc && echo "# внимание: шла проверка модуля" >> $RO; echo "# конец $(date +%T)" >> $RO
