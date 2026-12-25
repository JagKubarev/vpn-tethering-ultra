#!/system/bin/sh
# Подделка в середине приветствия TLS (mid.lua): 300 Б, пауза 1,5 с, приём, остаток. Свои nfqws2 — очереди 291–297, группы 3961–3969; рабочий обход не трогает. mid.sh адрес…
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; T=/data/local/tmp/mid.$$; mkdir $T; chmod 777 $T; CH=$M/zapret2/blobs/tls_clienthello_max_ru.bin; N=$(wc -c < $CH); J=""
BB=$(ls /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox 2>/dev/null | head -1)
LN="1:junk 2:rst 3:far 4:restart 5:overlap 6:disorder 7:combo"
O="-m owner --uid-owner 0 --gid-owner"; NAT="-m owner --uid-owner 0 --gid-owner 3961-3969"
rule() { echo "-p tcp --dport 443 -m owner --gid-owner 396$1 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 29$1 --queue-bypass"; }
net() { $I -t nat $1 OUTPUT $NAT -p tcp -j RETURN; for g in 8 9; do $I -t mangle $1 VPN_ZAPRET $O 396$g -j RETURN; done; for l in $LN; do $I -t mangle $1 POSTROUTING $(rule ${l%%:*}); done; }
off() { trap '' EXIT; net -D; [ -n "$J" ] && kill $J; rm -rf $T; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; net -I
for l in $LN; do $M/bin/nfqws2-arm64 --qnum=29${l%%:*} --uid=0:3998 --bind-fix4 --reasm-disable --lua-init=@$M/zapret2/lua/zapret-lib.lua --lua-init=@/data/local/tmp/mid.lua --blob=b_stun:@$M/zapret2/blobs/stun.bin --filter-tcp=443 --out-range=a --payload=all --lua-desync=vt_mid:mode=${l#*:} > $T/q${l%%:*} 2>&1 & J="$J $!"; done
sleep 1; for p in $J; do kill -0 $p 2>/dev/null || { echo "ERR nfqws2 $p не запустился"; tail -3 $T/q*; }; done
src() { case $1 in целиком) cat $CH;; хвост+CCS) head -c 300 $CH; sleep 1.5; tail -c +301 $CH; printf '\024\003\003\000\001\001';; *) head -c 300 $CH; sleep 1.5; tail -c +301 $CH;; esac; sleep 6; }
echo "НАЧАЛО4 $(date +%T)"; w=""; P=48300
for n in 1 2 3 4; do for a in $*; do for v in $LN 8:целиком 8:без_подделки 9:хвост+CCS; do P=$((P+1)); echo "$P $a ${v#*:}" >> $T/map
 ( src ${v#*:} | $M/bin/vtgid-arm64 396${v%%:*} -c "$BB nc -p $P -w 9 $a 443" > $T/$P.o 2>/dev/null ) & w="$w $!"; done; done; sleep 0.7; done
wait $w; while read -r p a v; do echo "$a $v $(wc -c < $T/$p.o)"; done < $T/map | awk '{ k=$1" "$2; n[k]++; if ($3>1000) o[k]++ } END { for (k in n) print "М", k, "ответили", o[k]+0 "/" n[k] }' | sort
echo "приём сработал: $(for l in $LN; do echo "${l#*:} $(grep -c vt_mid: $T/q${l%%:*})"; done | paste -sd' ')"; grep -hiE "error|attempt" $T/q* | sort | uniq -c | head -5; echo "КОНЕЦ4 $(date +%T)"
