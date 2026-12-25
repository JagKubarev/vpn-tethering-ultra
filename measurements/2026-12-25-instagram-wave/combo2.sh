#!/system/bin/sh
# combo2.sh: Подделка ДЛИНЫ приветствия TLS (long.lua), чужое имя в подделке длины. Свои nfqws2 — очереди 291–297, группы 3961–3969; рабочий обход не трогает. combo.sh
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; T=/data/local/tmp/combo2.$$; mkdir $T; chmod 777 $T; CH=$M/zapret2/blobs/tls_clienthello_max_ru.bin; N=$(wc -c < $CH); J=""
BB=$(ls /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox 2>/dev/null | head -1)
LN="1:v6 2:копия 3:max.ru 4:max.ru+разрез 5:max.ru_2000 6:google 7:max.ru_x4"
O="-m owner --uid-owner 0 --gid-owner"; NAT="-m owner --uid-owner 0 --gid-owner 3961-3969"
rule() { echo "-p tcp --dport 443 -m owner --gid-owner 396$1 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 29$1 --queue-bypass"; }
net() { $I -t nat $1 OUTPUT $NAT -p tcp -j RETURN; for g in 8 9; do $I -t mangle $1 VPN_ZAPRET $O 396$g -j RETURN; done; for l in $LN; do $I -t mangle $1 POSTROUTING $(rule ${l%%:*}); done; }
off() { trap '' EXIT; net -D; [ -n "$J" ] && kill $J; rm -rf $T; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; net -I
L="--lua-desync=vt_long_hello:len=4000:tcp_ts=-10000:fool=fool_nots"; F=--lua-desync=fake:blob=; N=--lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1
V="${F}st:tcp_ts=-10000 ${F}st:tcp_seq=-10000 ${F}mx:tcp_ts=-10000 ${F}mx:tcp_seq=-10000"
for l in $LN; do case ${l%%:*} in 1) a="$V $N";; 2) a="$L:repeats=2";; 3) a="$L:repeats=2:blob=mx";; 4) a="$L:repeats=2:blob=mx --lua-desync=multisplit:pos=midsld";; 5) a="--lua-desync=vt_long_hello:len=2000:tcp_ts=-10000:repeats=2:blob=mx";; 6) a="$L:repeats=2:blob=gg";; 7) a="$L:repeats=4:blob=mx";; esac
$M/bin/nfqws2-arm64 --qnum=29${l%%:*} --uid=0:3998 --bind-fix4 --lua-init=@$M/zapret2/lua/zapret-lib.lua --lua-init=@$M/zapret2/lua/zapret-antidpi.lua --lua-init=@/data/local/tmp/vt-test.lua --blob=st:@$M/zapret2/blobs/stun.bin --blob=gg:@$M/zapret2/blobs/tls_clienthello_www_google_com.bin --blob=mx:@$M/zapret2/blobs/tls_clienthello_max_ru.bin --filter-tcp=443 --filter-l7=tls --payload=tls_client_hello $a > $T/q${l%%:*} 2>&1 & J="$J $!"; done
sleep 1; for p in $J; do kill -0 $p 2>/dev/null || { echo "ERR nfqws2 $p не запустился"; tail -3 $T/q*; }; done
echo "НАЧАЛО8 $(date +%T)"; w=""; C2=$M/bin/curl
for n in 1 2 3; do for v in $LN 8:без_приёма; do
 for u in "вики1@@curl --resolve ya.ru:443:185.15.59.224 https://ya.ru/" "вики2@@curl --resolve ya.ru:443:185.15.59.240 https://ya.ru/" "вики_kyber@@$C2 --curves X25519MLKEM768:X25519 --resolve ya.ru:443:185.15.59.224 https://ya.ru/" \
  "discord@@curl https://discord.com/robots.txt" "x.com@@curl https://x.com/robots.txt" "youtube@@curl https://www.youtube.com/generate_204" "facebook@@curl https://www.facebook.com/robots.txt" "картинки_IG@@curl https://scontent-hel3-1.cdninstagram.com/" "linkedin@@curl https://www.linkedin.com/robots.txt" "rutracker@@curl https://rutracker.org/robots.txt" "reddit@@curl https://www.reddit.com/robots.txt"; do
 ( o=$($M/bin/vtgid-arm64 396${v%%:*} -c "${u#*@@} -sk -o /dev/null -m 7 -w '%{http_code}/%{time_appconnect}'"); echo "${u%%@@*} ${v#*:} $o" >> $T/r ) & w="$w $!"; done; sleep 0.45; done; done
wait $w; awk '{ if (!($1 in S)) { S[$1]=1; sn[++c]=$1 } if (!($2 in V)) { V[$2]=1; vn[++q]=$2 } n[$1,$2]++; if ($3 ~ /^[1-9]/) o[$1,$2]++ } END { for (i=1;i<=q;i++) { l="К " vn[i] ":"; for (j=1;j<=c;j++) l=l " " sn[j] " " o[sn[j],vn[i]]+0 "/" n[sn[j],vn[i]]; print l } }' $T/r | sort
grep -hiE "error|attempt|stack" $T/q* | sort | uniq -c | head -5; echo "КОНЕЦ8 $(date +%T)"
