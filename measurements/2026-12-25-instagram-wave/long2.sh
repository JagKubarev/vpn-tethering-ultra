#!/system/bin/sh
# Подделка ДЛИНЫ приветствия TLS (long.lua), настоящие сайты: страница целиком, отправка 20 КБ, закрытые по имени. Свои nfqws2 — очереди 291–297, группы 3961–3969; рабочий обход не трогает. long2.sh
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; T=/data/local/tmp/long2.$$; mkdir $T; chmod 777 $T; CH=$M/zapret2/blobs/tls_clienthello_max_ru.bin; N=$(wc -c < $CH); J=""
BB=$(ls /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox 2>/dev/null | head -1)
LN="1:len=2000 2:len=4000 3:len=4000:cut=100 4:len=4000:dis=1"
O="-m owner --uid-owner 0 --gid-owner"; NAT="-m owner --uid-owner 0 --gid-owner 3961-3969"
rule() { echo "-p tcp --dport 443 -m owner --gid-owner 396$1 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 29$1 --queue-bypass"; }
net() { $I -t nat $1 OUTPUT $NAT -p tcp -j RETURN; for g in 8 9; do $I -t mangle $1 VPN_ZAPRET $O 396$g -j RETURN; done; for l in $LN; do $I -t mangle $1 POSTROUTING $(rule ${l%%:*}); done; }
off() { trap '' EXIT; net -D; [ -n "$J" ] && kill $J; rm -rf $T; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; net -I
for l in $LN; do $M/bin/nfqws2-arm64 --qnum=29${l%%:*} --uid=0:3998 --bind-fix4 --reasm-disable --lua-init=@$M/zapret2/lua/zapret-lib.lua --lua-init=@/data/local/tmp/long.lua --blob=b_stun:@$M/zapret2/blobs/stun.bin --filter-tcp=443 --out-range=a --payload=all --lua-desync=vt_long:${l#*:} > $T/q${l%%:*} 2>&1 & J="$J $!"; done
sleep 1; for p in $J; do kill -0 $p 2>/dev/null || { echo "ERR nfqws2 $p не запустился"; tail -3 $T/q*; }; done
head -c 20000 /dev/urandom > $T/up; chmod 644 $T/up
WK="--resolve ru.wikipedia.org:443:185.15.59.224"
echo "НАЧАЛО6 $(date +%T)"; w=""
for n in 1 2 3; do for v in $LN 8:без_приёма; do
 for u in "страница@@$WK https://ru.wikipedia.org/wiki/%D0%A0%D0%BE%D1%81%D1%81%D0%B8%D1%8F" "3_запроса@@$WK https://ru.wikipedia.org/robots.txt -o /dev/null https://ru.wikipedia.org/wiki/Android -o /dev/null https://ru.wikipedia.org/wiki/Linux" "отправка_20КБ@@$WK --data-binary @$T/up https://ru.wikipedia.org/w/api.php" \
  "discord@@https://discord.com/" "rutracker@@https://rutracker.org/" "x.com@@https://x.com/" "facebook@@https://www.facebook.com/" "картинки_IG@@https://scontent-hel3-1.cdninstagram.com/" "youtube@@https://www.youtube.com/generate_204" "linkedin@@https://www.linkedin.com/" "github@@https://github.com/robots.txt"; do
 ( o=$($M/bin/vtgid-arm64 396${v%%:*} -c "curl -sk -o /dev/null -m 12 -w '%{http_code}/%{size_download}/%{time_total} ' ${u#*@@}"); echo "${u%%@@*} ${v#*:} $o" >> $T/r ) & w="$w $!"; done; sleep 0.5; done; done
wait $w; awk '{ k=$1" "$2; n[k]++; g=1; for (i=3;i<=NF;i++) if ($i ~ /^000/) g=0; if (NF<3) g=0; if (g) { o[k]++; e[k]=$3" "$4" "$5 } } END { for (k in n) print "Р", k, "ответили", o[k]+0 "/" n[k], e[k] }' $T/r | sort
echo "приём сработал: $(for l in $LN; do echo "${l%%:*} $(grep -c vt_long: $T/q${l%%:*})"; done | paste -sd' ')"; grep -hiE "error|attempt" $T/q* | sort | uniq -c | head -5; echo "КОНЕЦ6 $(date +%T)"
