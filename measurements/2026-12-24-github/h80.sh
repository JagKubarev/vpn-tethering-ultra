#!/system/bin/sh
# HTTP на порту 80: какая порча подделки открывает закрытый сайт и не глушит соединение через ~2,4 с. Все варианты одновременно, у каждого
# свой nfqws2, очередь 281+, группа 3961+ и порты телефона 45100+ (по ним — ответы в ту же очередь: нужны ip_autottl). ~40 с
# знаки: + ответил тем же соединением, N — новым, - молчит, Y — заглушка оператора. N=кругов STEP=с NR=запросов SITES VARS
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/vt_h80; rm -rf $T; mkdir $T; I="iptables -w 3 -t mangle"; W=$(grep '^wan=' $M/status | cut -d= -f2)
SITES=${SITES:-"www.dw.com www.bbc.com www.reddit.com pypi.org www.apple.com soundcloud.com rutracker.org www.facebook.com"}; VARS=${VARS:-"ack seq ts md5 sum pass raw"}; NP=""
F="fake:blob=tls_google:tls_mod=sni=xn--80aneakq8a4c.xn--p1ai:ip_autottl=-1,3-20:repeats=2"
tr80() { case $1 in ack) echo "--lua-desync=$F:tcp_ack=-66000" ;; seq) echo "--lua-desync=$F:tcp_seq=-10000" ;; ts) echo "--lua-desync=$F:tcp_ts=-10000" ;; md5) echo "--lua-desync=$F:tcp_md5" ;;
 sum) echo "--lua-desync=$F:badsum" ;; ttl) echo "--lua-desync=$F" ;; akn) echo "--lua-desync=$(echo $F | sed 's/:ip_autottl=[^:]*//'):tcp_ack=-66000" ;; sqn) echo "--lua-desync=$(echo $F | sed 's/:ip_autottl=[^:]*//'):tcp_seq=-10000" ;; *) echo "--lua-desync=pass" ;; esac; }
RO() { echo "POSTROUTING -o $W -p tcp --dport 80 -m owner --gid-owner $((3960+$1)) -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $((280+$1)) --queue-bypass"; }
RI() { echo "PREROUTING -i $W -p tcp --sport 80 --dport $((45000+$1*100)):$((45099+$1*100)) -m connbytes --connbytes 1:15 --connbytes-mode packets --connbytes-dir reply -j NFQUEUE --queue-num $((280+$1)) --queue-bypass"; }
G="-m owner --gid-owner 3961-3969"
clean() { trap '' INT TERM HUP; [ -n "$NP" ] && kill $NP 2>/dev/null; i=0; for v in $VARS; do i=$((i+1)); $I -D $(RO $i); $I -D $(RI $i); done; $I -D VPN_ZAPRET $G -j RETURN; iptables -w 3 -t nat -D OUTPUT $G -p tcp -j RETURN; rm -rf $T; }
trap 'clean 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
P=$(ps -A -o PID,ARGS | awk '/qnum=200 / && !/awk/ {print $1; exit}'); H=$(tr '\0' ' ' < /proc/$P/cmdline); H=${H%%--filter-tcp*}
$I -I VPN_ZAPRET 1 $G -j RETURN; iptables -w 3 -t nat -I OUTPUT 1 $G -p tcp -j RETURN
i=0; for v in $VARS; do i=$((i+1)); [ $v = raw ] && continue; set -f
 $(echo "$H" | sed "s/--qnum=200/--qnum=$((280+i))/") --filter-tcp=80 --filter-l7=http --payload=http_req $(tr80 $v) > $T/nq.$i 2>&1 & NP="$NP $!"; set +f; $I -I $(RO $i); $I -I $(RI $i); done; sleep 1.5
for p in $NP; do kill -0 $p 2>/dev/null || { tail -n 3 $T/nq.*; exit 1; }; done
for s in $SITES; do a=$(ping -c1 -W2 $s 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'); [ -n "$a" ] && echo "$s $a"; done > $T/ips
one() { u=http://$3/robots.txt; O=; U=; q=0; while [ $q -lt ${NR:-5} ]; do O="$O -o /dev/null"; U="$U $u"; q=$((q+1)); done
 r=$($M/bin/vtgid-arm64 $((3960+$1)) -c "$M/bin/curl -s $O -m 4 --rate $((3600/${STEP:-1}))/h --local-port $((45000+$1*100+$5))-$((45000+$1*100+$5+2)) --resolve $3:80:$4 -w '%{http_code} %{num_connects} %{redirect_url}\n' $U" 2>/dev/null | awk '{c="+"; if(NR>1 && $2!="0")c="N"; if($1=="000")c="-"; if($3 ~ /yota/)c="Y"; printf "%s", c}'); echo "$2 $3 $r" >> $T/r; }
n=0; for k in $(seq 1 ${N:-3}); do PS=""; while read -r s a; do i=0; for v in $VARS; do i=$((i+1)); one $i $v $s $a $n < /dev/null & PS="$PS $!"; done; n=$((n+3)); done < $T/ips; wait $PS; done
[ -n "$ALL" ] && sort $T/r
awk '{k=$1; h=$2; S[h]=1; if(!(k in V)){V[k]=1;O[++c]=k} n[k,h]++; r=$3; if(r ~ /Y/)y[k,h]++; else if(r=="" || substr(r,1,1)=="-")x[k,h]++; else if(r ~ /-/)b[k,h]++; else g[k,h]++} END{print "живо/обрыв/заглушка/молчит"; for(h in S){printf "%-18s",h; for(i=1;i<=c;i++){k=O[i]; printf " %s %d/%d/%d/%d",k,g[k,h],b[k,h],y[k,h],x[k,h]} print ""}}' $T/r; sort $T/r | awk '!s[$1$2]++' | grep -E '^(ack|raw|seq) ' | head -24
