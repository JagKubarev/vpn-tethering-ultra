#!/system/bin/sh
# Молчание после запроса: окно как в модуле (1) против двойного (2: ещё раз на запросе, ramp2.lua) — разом, куски 0,5 МБ, свои nfqws2. ONLY — рег. выражение адресов. sh win3.sh СЕК КРУГОВ файл... — четыре запроса подряд в одном соединении, потом длинный кусок СЕК с (скорость)
I="iptables -w 5"; NP=""
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; T=/data/local/tmp/sil.$$; mkdir $T; chmod 777 $T; S=$1; R=$2; shift 2; W=$(grep '^wan=' $M/status | cut -d= -f2); C=/data/local/tmp/vt_silcurl; cp $M/bin/curl $C; chmod 755 $C; E=$(($(date +%s)+60))
j=0; w=""; for f in "$@"; do j=$((j+1)); ( $V 3996 -c "curl -skL -m 9 -r 0-999 -o /dev/null -w '%{http_code} %{remote_ip} %{url_effective}\n' https://redirector.gvt1.com/edgedl/android/studio/$f" > $T/u$j ) & w="$w $!"; done; wait $w
cat $T/u[0-9]* | awk '$1 == 206 && $2 !~ /^188/ && !z[$2]++' | head -12 > $T/ok; echo "стоек $(grep -c . $T/ok)"
[ -n "$ONLY" ] && { grep -E " ($ONLY) " $T/ok > $T/ok1; mv $T/ok1 $T/ok; }; echo "берём $(grep -c . $T/ok)"
rl() { $I -t nat $1 OUTPUT -p tcp -m owner --gid-owner 3961-3962 -j RETURN; $I -t mangle $1 VPN_ZAPRET -p tcp -m owner --gid-owner 3961-3962 -j RETURN
 for n in 1 2; do $I -t mangle $1 POSTROUTING -p tcp --dport 443 -m owner --gid-owner 396$n -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 29$n --queue-bypass; done; }
A=$(tr '\0' ' ' < /proc/$(pgrep -f "nfqws2.*--qnum=200" | head -1)/cmdline); H=${A%%--filter-tcp*}
for n in 1 2; do [ $n = 1 ] && l=vt_wssize_ramp || l=vt_wssize_ramp2; set -f; $(echo "$H" | sed "s/--qnum=200/--qnum=29$n/") --lua-init=@/data/local/tmp/ramp2.lua --filter-tcp=443 --out-range=a --payload=all --lua-desync=$l:wsize=1:scale=1 --payload=tls_client_hello --lua-desync=fake:blob=vt_v6_stun:repeats=2:tcp_ts=-10000 --lua-desync=multisplit:pos=midsld > $T/nq$n 2>&1 & NP="$NP $!"; set +f; done
sleep 1.2; for p in $NP; do kill -0 $p 2>/dev/null || { tail -n 3 $T/nq*; rm -rf $T $C; exit 1; }; done; rl -I
tcpdump -i $W -s 100 -w /data/local/tmp/sil.pcap 'tcp port 443 and (net 74.125.0.0/16 or net 173.194.0.0/16)' >/dev/null 2>&1 & D=$!; trap 'rl -D 2>/dev/null; kill $D $NP 2>/dev/null; rm -rf $T $C' EXIT; trap 'exit 1' INT TERM HUP; sleep 0.7
r=0; while [ $r -lt $R ]; do r=$((r+1)); [ $(date +%s) -lt $E ] || break; w=""; for m in 1 2; do i=0; while read -r c a u; do i=$((i+1)); h=${u#*://}; h=${h%%/*}; : > $T/q$m$i
 for q in 1 2 3 4; do [ $q -gt 1 ] && echo next; printf 'url = "%s"\nrange = %s-%s\ninsecure\nsilent\nhttp1.1\nmax-time = 5\nresolve = "%s:443:%s"\noutput = /dev/null\nwrite-out = "%%{http_code}:%%{num_connects}:%%{size_download}:%%{time_starttransfer} "\n' "$u" $((r*9000000+q*2000000)) $((r*9000000+q*2000000+400000)) $h $a; done > $T/q$m$i; chmod 644 $T/q$m$i
 ( o=$($V 396$m -c "$C -K $T/q$m$i"); echo "Q $r $m $a $o" >> $T/res ) & w="$w $!"; done < $T/ok; done; wait $w; done
head -3 $T/ok | while read -r c a u; do h=${u#*://}; h=${h%%/*}; printf 'url = "%s"\n' "$u" > $T/kl; chmod 644 $T/kl; for m in 1 2; do o=$($V 396$m -c "$C -s -k --http1.1 -m $S -r 100000000-190000000 --resolve $h:443:$a -K $T/kl -o /dev/null -w '%{http_code} %{size_download} %{speed_download}'"); echo "L $m $a $o" >> $T/res; done; done; cat $T/res; date +%T; dumpsys battery | grep level
