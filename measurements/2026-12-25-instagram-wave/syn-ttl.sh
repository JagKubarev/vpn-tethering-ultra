#!/system/bin/sh
# syn-ttl.sh: до какого хопа доходят SYN и пинг (TTL 2–16) — кто ответил «время вышло». Своя очередь 298, группа 3970; рабочий обход не трогает. ~20 с
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; T=/data/local/tmp/synt.$$; mkdir $T; W=$(sed -n 's/^wan=//p' $M/status)
O="-m owner --uid-owner 0 --gid-owner 3970"; Q="-p tcp --dport 443 -m owner --gid-owner 3970 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 298 --queue-bypass"
net() { $I -t nat $1 OUTPUT $O -p tcp -j RETURN; $I -t mangle $1 VPN_ZAPRET $O -j RETURN; $I -t mangle $1 POSTROUTING $Q; }
off() { trap '' EXIT; net -D; kill $P $D; rm -rf $T; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; net -I
$M/bin/nfqws2-arm64 --qnum=298 --uid=0:3970 --bind-fix4 --lua-init=@$M/zapret2/lua/zapret-lib.lua --lua-init=@/data/local/tmp/syn.lua --filter-tcp=443 --payload=all --lua-desync=vt_syn:ttl=1 > $T/q 2>&1 & P=$!
TG="149.154.167.51 149.154.175.50 91.108.56.130"; C="1.1.1.1 185.15.59.224"; F="icmp[icmptype]=11"; for a in $TG $C; do F="$F or (tcp and host $a)"; done
tcpdump -ni $W -v -s 200 "$F or icmp[icmptype]=0" > $T/d 2>/dev/null & D=$!
sleep 1; kill -0 $P || tail -3 $T/q; echo "НАЧАЛО $(date +%T) $W"; w=""; k=0
c() { $M/bin/vtgid-arm64 3970 -c "curl -s -o /dev/null -m 5 --interface $W http://$1:443/" & w="$w $!"; }
AL="149.154.167.51 149.154.175.50 91.108.56.130 1.1.1.1 185.15.59.224"
for n in 1 2; do for h in 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do for a in $AL; do c $a; ping -I $W -c 1 -W 2 -t $h -s $((100+h)) $a >/dev/null 2>&1 & done; sleep 0.15; done; done
wait $w; sleep 1; kill $D; sleep 0.5; grep "^vt_syn" $T/q > $T/v
cat $T/v; echo ==; cat $T/d   # разбор — syn-ttl.py
