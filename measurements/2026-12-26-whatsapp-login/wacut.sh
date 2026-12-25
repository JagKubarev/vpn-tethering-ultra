#!/system/bin/sh
# Разрез первого сообщения WhatsApp своим nfqws2: без приёма / после 1-го байта / после 2-го / после 1-го и 2-го. sh wacut.sh [кругов]; ~25 с на круг
M=/data/adb/modules/vpn-to-hotspot-usb; L=/data/local/tmp; I="iptables -w 5"; NP=""; T=$L/wacut.$$; mkdir $T; chmod 777 $T
A=$(tr '\0' ' ' < /proc/$(pgrep -f "nfqws2.*--qnum=200" | head -1)/cmdline); H=${A%%--filter-tcp*}
rl() { $I -t nat $1 OUTPUT -p tcp -m owner --gid-owner 3971-3974 -j RETURN; $I -t mangle $1 VPN_ZAPRET -p tcp -m owner --gid-owner 3971-3974 -j RETURN
 for n in 2 3 4; do $I -t mangle $1 POSTROUTING -p tcp -m owner --gid-owner 397$n -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 28$((n+3)) --queue-bypass; done; }
trap 'rl -D 2>/dev/null; [ -n "$NP" ] && kill $NP 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP
for x in 2:1 3:2 4:1,2; do set -f; $(echo "$H" | sed "s/--qnum=200/--qnum=28$((${x%%:*}+3))/") --filter-tcp=443,5222,80 --out-range=-d8 --payload=unknown,http_req --lua-desync=multisplit:payload=all:pos=${x#*:} > $T/nq${x%%:*} 2>&1 & NP="$NP $!"; set +f; done
sleep 1.2; for p in $NP; do kill -0 $p 2>/dev/null || { tail -n 3 $T/nq*; exit 1; }; done; rl -I
i=0; while [ $i -lt ${1:-2} ]; do i=$((i+1)); for g in 1:без_приёма 2:после_1 3:после_2 4:после_1_и_2; do w=""
 ( $M/bin/vtgid-arm64 397${g%%:*} -c "$L/wachat wa,app,ed 57.144.75.33:5222 57.144.75.33:443 57.144.249.33:5222; $L/wachat chat 57.144.75.33:80" | sed "s/^/${g#*:} /" ) & done; wait $(jobs -p | grep -vE "^($(echo $NP | tr ' ' '|'))$"); done | awk '{k=$1" "$2" "$3; split($5,a,"/"); o[k]+=a[1]; n[k]+=a[2]; d[k]=$6} END{for(k in n) print k, o[k]"/"n[k], d[k]}' | sort
