#!/system/bin/sh
# Подделка ДЛИНЫ приветствия TLS (long.lua), сколько можно отправить от клиента (POST 1–20 КБ). Свои nfqws2 — очереди 291–297, группы 3961–3969; рабочий обход не трогает. long3.sh
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; T=/data/local/tmp/long3.$$; mkdir $T; chmod 777 $T; CH=$M/zapret2/blobs/tls_clienthello_max_ru.bin; N=$(wc -c < $CH); J=""
BB=$(ls /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox 2>/dev/null | head -1)
LN="1:len=4000 2:len=6000 3:len=7000 4:len=4000:hs=15000 5:len=4000:hs=15000:ref=1 6:len=4000:hs=60000:ref=1 7:len=4000:ref=1"
O="-m owner --uid-owner 0 --gid-owner"; NAT="-m owner --uid-owner 0 --gid-owner 3961-3969"
rule() { echo "-p tcp --dport 443 -m owner --gid-owner 396$1 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 29$1 --queue-bypass"; }
net() { $I -t nat $1 OUTPUT $NAT -p tcp -j RETURN; for g in 8 9; do $I -t mangle $1 VPN_ZAPRET $O 396$g -j RETURN; done; for l in $LN; do $I -t mangle $1 POSTROUTING $(rule ${l%%:*}); done; }
off() { trap '' EXIT; net -D; [ -n "$J" ] && kill $J; rm -rf $T; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; net -I
for l in $LN; do $M/bin/nfqws2-arm64 --qnum=29${l%%:*} --uid=0:3998 --bind-fix4 --reasm-disable --lua-init=@$M/zapret2/lua/zapret-lib.lua --lua-init=@/data/local/tmp/long.lua --blob=b_stun:@$M/zapret2/blobs/stun.bin --filter-tcp=443 --out-range=a --payload=all --lua-desync=vt_long:${l#*:} > $T/q${l%%:*} 2>&1 & J="$J $!"; done
sleep 1; for p in $J; do kill -0 $p 2>/dev/null || { echo "ERR nfqws2 $p не запустился"; tail -3 $T/q*; }; done
for z in 1000 3000 5000 20000; do head -c $z /dev/urandom > $T/up$z; done; chmod 644 $T/up*
echo "НАЧАЛО7 $(date +%T)"; w=""
for a in 185.15.59.224 185.15.59.240 github; do for z in 1000 3000 5000 20000; do for v in $LN 8:без_приёма; do
 case $a in github) [ $z = 20000 ] || continue; u="https://github.com/session";; *) u="--resolve ya.ru:443:$a https://ya.ru/w/api.php";; esac
 ( o=$($M/bin/vtgid-arm64 396${v%%:*} -c "curl -sk --http1.1 -H Expect: -o /dev/null -m 9 --data-binary @$T/up$z -w '%{http_code}/%{size_upload}/%{time_appconnect}' $u"); echo "$a:$z ${v#*:} $o" >> $T/r ) & w="$w $!"; done; sleep 0.3; done; done
wait $w; sed -E 's/^185[0-9.]+:/вики:/' $T/r | awk '{ k=$1" "$2; n[k]++; if ($3 !~ /^000/) o[k]++; e[k]=e[k]" "$3 } END { for (k in n) print "О", k, "ответили", o[k]+0 "/" n[k], e[k] }' | sort -k2,2V -k3
echo "приём сработал: $(for l in $LN; do echo "${l%%:*} $(grep -c vt_long: $T/q${l%%:*})"; done | paste -sd' ')"; grep -hiE "error|attempt" $T/q* | sort | uniq -c | head -5; echo "КОНЕЦ7 $(date +%T)"
