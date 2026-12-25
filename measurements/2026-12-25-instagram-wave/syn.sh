#!/system/bin/sh
# Приёмы на SYN к Telegram (syn.lua): считаем SYN-ACK по пакетам. Своя очередь 298, группа 3970; рабочий обход не трогает. ~20 с
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; T=/data/local/tmp/syn.$$; mkdir $T; W=$(sed -n 's/^wan=//p' $M/status)
O="-m owner --uid-owner 0 --gid-owner 3970"; Q="-p tcp --dport 443 -m owner --gid-owner 3970 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 298 --queue-bypass"
net() { $I -t nat $1 OUTPUT $O -p tcp -j RETURN; $I -t mangle $1 VPN_ZAPRET $O -j RETURN; $I -t mangle $1 POSTROUTING $Q; }
off() { trap '' EXIT; net -D; kill $P $D; rm -rf $T; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; net -I
$M/bin/nfqws2-arm64 --qnum=298 --uid=0:3970 --bind-fix4 --lua-init=@$M/zapret2/lua/zapret-lib.lua --lua-init=@/data/local/tmp/syn.lua --filter-tcp=443 --payload=all --lua-desync=vt_syn > $T/q 2>&1 & P=$!
TG="149.154.167.51 149.154.175.50 91.108.56.130"; C="1.1.1.1 185.15.59.224"; F="icmp[icmptype]=11"; for a in $TG $C; do F="$F or (tcp and host $a)"; done
tcpdump -ni $W -s 160 "$F" > $T/d 2>/dev/null & D=$!
sleep 1; kill -0 $P || tail -3 $T/q; echo "НАЧАЛО $(date +%T) $W"; w=""; k=0
c() { $M/bin/vtgid-arm64 3970 -c "curl -s -o /dev/null -m 5 --interface $W http://$1:443/" & w="$w $!"; }
for n in 1 2; do for a in $TG $C; do for m in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19; do c $a; done; done; sleep 2.5; done
for h in 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18; do for a in 149.154.167.51 1.1.1.1; do c $a; done; sleep 0.1; done
wait $w; sleep 1; kill $D; sleep 0.5
set -- 1:обычный 2:SYN-ACK_вперёд 3:SYN-ACK_TTL7 4:SYN-ACK_битая_сумма 5:данные_16Б 6:данные_1200Б 7:опции_до_40Б 8:без_опций 9:фрагменты_24 10:фрагменты_8 11:фрагменты_наоборот 12:PSH+URG 13:ECE+CWR 14:запасные_биты 15:RST_вперёд 16:20_копий 17:DSCP 18:ACK_с_данными_вперёд 19:опции_IP
grep "^vt_syn" $T/q > $T/v; awk '/Flags \[S\.\]/ { a=$3; sub(/\.443$/,"",a); n=split($5,q,"."); sub(/:/,"",q[n]); print "A", q[n], a }' $T/d | sort -u > $T/a
for x in "$@"; do echo "$x вышло $(grep -c " ${x%%:*}\$" $T/v) | $(for a in $TG $C; do awk -v a="$a" -v m=${x%%:*} '$1=="vt_syn" { if ($3==m) v[$2]=1 } $1=="A" && $3==a && ($2 in v) { n++ } END { printf "%s %d/2  ", a, n }' $T/v $T/a; done)"; done
for a in 149.154.167.51 1.1.1.1; do echo "$a SYN-ACK при TTL: $(awk -v a="$a" '$1=="vt_syn" { v[$2]=$3 } $1=="A" && $3==a && v[$2]>100 { print v[$2]-100 }' $T/v $T/a | sort -nu | paste -sd' ')"; done
grep -viE "^vt_syn " $T/q | grep -iE "error|attempt|bad" | sort | uniq -c | head -5; echo "КОНЕЦ $(date +%T)"
