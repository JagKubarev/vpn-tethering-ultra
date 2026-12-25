#!/system/bin/sh
# Подделка ДЛИНЫ приветствия в QUIC (qlong.lua), curl с HTTP/3. qlong.sh [имя:адрес…], по умолчанию Meta и discord. Свои nfqws2 — очереди 281–287, группы 3971–3979; рабочий обход не трогает. 
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; T=/data/local/tmp/qlong.$$; mkdir $T; chmod 777 $T; CH=$M/zapret2/blobs/tls_clienthello_max_ru.bin; N=$(wc -c < $CH); J=""
BB=$(ls /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox 2>/dev/null | head -1)
LN="1:как_сейчас_x16 2:len=0:n=16 3:len=1200:n=16 4:len=4000:n=16 5:len=2000:n=16 6:len=4000:dcid=1:ttl=12:n=16 7:len=16000:n=16"
O="-m owner --uid-owner 0 --gid-owner"; NAT="-m owner --uid-owner 0 --gid-owner 3971-3979"
rule() { echo "-p udp --dport 443 -m owner --gid-owner 397$1 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 28$1 --queue-bypass"; }
net() { $I -t nat $1 OUTPUT $NAT -j RETURN; $I $1 OUTPUT $NAT -p udp --dport 443 -j ACCEPT; $I -t mangle $1 VPN_ZAPRET $NAT -j RETURN; for l in $LN; do $I -t mangle $1 POSTROUTING $(rule ${l%%:*}); done; }
off() { trap '' EXIT; net -D; [ -n "$J" ] && kill $J; rm -rf $T; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; net -I
for l in $LN; do n=${l%%:*}; case $n in 1) a="--lua-desync=fake:blob=gg:ip_ttl=18:repeats=16";; *) a="--lua-desync=vt_qlong:${l#*:}";; esac
$M/bin/nfqws2-arm64 --qnum=28$n --uid=0:397$n --bind-fix4 --lua-init=@$M/zapret2/lua/zapret-lib.lua --lua-init=@$M/zapret2/lua/zapret-antidpi.lua --lua-init=@/data/local/tmp/qlong.lua $([ "$DUMP" ] && echo "--lua-init=QL_DUMP='/data/local/tmp/qdump.$n'") --blob=mx:@$CH --blob=gg:@$M/zapret2/blobs/quic_initial_www_google_com.bin --filter-udp=443 --payload=quic_initial $a > $T/q$n 2>&1 & J="$J $!"; done
sleep 1; for p in $J; do kill -0 $p 2>/dev/null || { echo "ERR nfqws2 $p не запустился"; tail -3 $T/q*; }; done
H=scontent-hel3-1.cdninstagram.com; [ -n "$1" ] || set -- $H:57.144.74.192 www.instagram.com:57.144.14.192 discord.com:162.159.137.232
echo "НАЧАЛО-Q $(date +%T)"; w=""
for n in 1 2 3 4; do for x in $*; do h=${x%%:*}; a=${x#*:}; for v in $LN 8:без_приёма; do
 ( o=$($M/bin/vtgid-arm64 397${v%%:*} -c "$M/bin/curl -sk --http3-only -o /dev/null -m 5 -w '%{http_code}/%{time_appconnect}' --resolve $h:443:$a https://$h/favicon.ico"); echo "$a ${v#*:} $o" >> $T/r ) & w="$w $!"; done; done; sleep 0.9; done
wait $w; awk '{ k=$2; if (!(k in V)) { V[k]=1; vn[++q]=k } if (!($1 in S)) { S[$1]=1; sn[++c]=$1 } n[$1,k]++; if ($3 ~ /^[1-9]/) o[$1,k]++ } END { for (i=1;i<=q;i++) { l="К " vn[i] ":"; for (j=1;j<=c;j++) l=l "  " sn[j] " " o[sn[j],vn[i]]+0 "/" n[sn[j],vn[i]]; print l } }' $T/r | sort
echo "приём сработал: $(for l in $LN; do echo "${l%%:*} $(grep -c "vt_qlong:.*ушло" $T/q${l%%:*})"; done | paste -sd' ') не ушло: $(cat $T/q* | grep -c "НЕ УШЛО")"; grep -hiE "error|attempt" $T/q* | sort | uniq -c | head -5; echo "КОНЕЦ-Q $(date +%T)"
