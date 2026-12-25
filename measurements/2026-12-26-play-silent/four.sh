#!/system/bin/sh
# Молчание после запроса, четыре способа вперемежку: гонка модуля (uid 10134), она же с малым окном на запросе (reqwin.lua), двойное малое окно (ramp2.lua), без окна. sh four.sh СЕК КРУГОВ файл...
I="iptables -w 5"; NP=""
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; T=/data/local/tmp/sil.$$; mkdir $T; chmod 777 $T; S=$1; R=$2; shift 2; W=$(grep '^wan=' $M/status | cut -d= -f2); C=/data/local/tmp/vt_silcurl; cp $M/bin/curl $C; chmod 755 $C; E=$(($(date +%s)+72))
j=0; w=""; for f in "$@"; do j=$((j+1)); ( $V 3996 -c "curl -skL -m 9 -r 0-999 -o /dev/null -w '%{http_code} %{remote_ip} %{url_effective}\n' https://redirector.gvt1.com/edgedl/android/studio/$f" > $T/u$j ) & w="$w $!"; done; wait $w
cat $T/u[0-9]* | awk '$1 == 206 && $2 !~ /^188/ && !z[$2]++' | head -12 > $T/ok; echo "стоек $(grep -c . $T/ok)"
[ -n "$ONLY" ] && { grep -E " ($ONLY) " $T/ok > $T/ok1; mv $T/ok1 $T/ok; }; echo "берём $(grep -c . $T/ok)"
rl() { $I -t nat $1 OUTPUT -p tcp -m owner --gid-owner 3961-3962 -j RETURN; $I -t mangle $1 VPN_ZAPRET -p tcp -m owner --gid-owner 3961-3962 -j RETURN
 for n in 1 2; do $I -t mangle $1 POSTROUTING -p tcp --dport 443 -m owner --gid-owner 396$n -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 29$n --queue-bypass; done; }
rq() { $I -t mangle $1 VPN_ZAPRET -p tcp --dport 443 -m owner --gid-owner 3993 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 293 --queue-bypass; }
A=$(tr '\0' ' ' < /proc/$(pgrep -f "nfqws2.*--qnum=200" | head -1)/cmdline); H=${A%%--filter-tcp*}
for n in 1 2 3; do case $n in 1) l="--lua-desync=pass" ;; 2) l="--lua-desync=vt_wssize_ramp2:wsize=1:scale=1" ;; 3) l="--lua-desync=vt_req_win:wsize=1" ;; esac; set -f
 $(echo "$H" | sed "s/--qnum=200/--qnum=29$n/") --lua-init=@/data/local/tmp/ramp2.lua --lua-init=@/data/local/tmp/reqwin.lua --filter-tcp=443 --out-range=a --payload=all $l --payload=tls_client_hello --lua-desync=fake:blob=vt_v6_stun:repeats=2:tcp_ts=-10000 --lua-desync=multisplit:pos=midsld > $T/nq$n 2>&1 & NP="$NP $!"; set +f; done
sleep 1.2; for p in $NP; do kill -0 $p 2>/dev/null || { tail -n 3 $T/nq*; rm -rf $T $C; exit 1; }; done; rl -I
tcpdump -i $W -s 100 -w /data/local/tmp/sil.pcap 'tcp port 443 and (net 74.125.0.0/16 or net 173.194.0.0/16)' >/dev/null 2>&1 & D=$!; trap 'rl -D 2>/dev/null; rq -D 2>/dev/null; kill $D $NP 2>/dev/null; rm -rf $T $C' EXIT; trap 'exit 1' INT TERM HUP; sleep 0.7
go() { # имя: гонка | гонка+окно | двойное_окно | без_окна
 i=0; while read -r c a u; do i=$((i+1)); h=${u#*://}; h=${h%%/*}; k=$T/k$1$i; printf 'url = "%s"\n' "$u" > $k; chmod 644 $k
 c="$C -s -k --http1.1 -m $S -r $((r*3000000))-$((r*3000000+500000)) --resolve $h:443:$a -K $k -o /dev/null -w '%{http_code} порт %{local_port} tls %{time_appconnect} ответ %{time_starttransfer} байт %{size_download}'"
 ( case $1 in гонка*) o=$(su 10134 -c "$c" 2>/dev/null) ;; двойное*) o=$($V 3962 -c "$c") ;; *) o=$($V 3961 -c "$c") ;; esac; echo "$r $1 $a $o" >> $T/res ) & w="$w $!"; done < $T/ok; }
r=0; while [ $r -lt $R ]; do r=$((r+1)); [ $(date +%s) -lt $E ] || break; w=""; go гонка; go двойное_окно; wait $w; rq -I; w=""; go гонка+окно; go без_окна; wait $w; rq -D; done; cat $T/res; tail -3 /data/local/tmp/vpn_tether_vtrace.log 2>/dev/null; date +%T; dumpsys battery | grep level
