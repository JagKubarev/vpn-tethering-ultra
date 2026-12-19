#!/system/bin/sh
set -e
D=/data/local/tmp/vt8m1812
cd "$D"
[ ! -d /proc/23346 ]
for p in 23816 23774; do
    [ "$(readlink /proc/$p/cwd)" = "$D" ]
    [ "$(cat /proc/$p/comm)" = nfqws2-arm64 ]
done
IPT=/system/bin/iptables
W=rmnet_data2
"$IPT" -w 3 -t mangle -D POSTROUTING -o "$W" -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner 3970 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 218 --queue-bypass
"$IPT" -w 3 -t mangle -D POSTROUTING -o "$W" -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner 3971 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 217 --queue-bypass
"$IPT" -w 3 -t mangle -D OUTPUT -o "$W" -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner 3970-3971 -j CONNMARK --set-xmark 0x08000000/0x08000000
kill 23816 23774
rmdir lock
rm -f "$D/pkt.tmp" "$D/request"
sleep 1
cat /proc/net/netfilter/nfnetlink_queue
