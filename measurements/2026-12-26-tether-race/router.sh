#!/system/bin/sh
# Раздающий телефон: гонки TCP (vtrace) и QUIC (vtqrace) для клиента раздачи — стенд, в модуле их для раздачи нет. Различаю способы по порту
# клиента: TCP 21000–21999 → vtrace, UDP 23000–23999 → vtqrace, остальное — как раздаёт модуль. DNAT на 127.0.0.1 (route_localnet): программы
# слушают только петлю. router.sh СЕК [интерфейс раздачи] [coin|loss]; журналы tr.race, tr.qrace. coin — имитация стоек YOTA: каждое новое соединение
# к адресам tr.links с вероятностью 1/2 молчит после рукопожатия TCP (у QUIC — совсем), и так до своего конца; loss — теряется 5 % пакетов от них
cd /data/local/tmp; M=/data/adb/modules/vpn-to-hotspot-usb; T=${2:-ap0}; W=$(sed -n 's/^wan=//p' $M/status); V=$M/bin/vtgid-arm64; I="iptables -w 5"
[ -x $V ] || V=$M/bin/vtgid-arm; S=${V##*-}; L=/proc/sys/net/ipv4/conf/$T/route_localnet; l0=$(cat $L); P=""; C=$3; O="-o $W --dport 443 -m conntrack --ctstate NEW"
rul() { $I -t nat -$1 PREROUTING -i $T -p tcp --dport 443 --sport 21000:21999 -j DNAT --to-destination 127.0.0.1:5381
 $I -t nat -$1 PREROUTING -i $T -p udp --dport 443 --sport 23000:23999 -j DNAT --to-destination 127.0.0.1:5382
 $I -t raw -$1 PREROUTING -i $T -d 127.0.0.0/8 -j DROP; }   # снаружи на петлю — нельзя
# 0x00200000 — жребий брошен, 0x00100000 — молчит
coin() { for a in $(cut -d' ' -f2 tr.links | sort -u); do for p in tcp udp; do n=; [ $p = tcp ] && n="-m length --length 100:65535"
 $I -t mangle -$1 POSTROUTING -p $p -d $a $O -m connmark --mark 0/0x00200000 -j CONNMARK --set-xmark 0x00200000/0x00200000
 $I -t mangle -$1 POSTROUTING -p $p -d $a $O -m connmark --mark 0/0x00200000 -m statistic --mode random --probability 0.5 -j CONNMARK --set-xmark 0x00300000/0x00300000
 $I -t mangle -$1 PREROUTING -i $W -p $p -s $a --sport 443 -m connmark --mark 0x00100000/0x00100000 $n -j DROP; done; done; }
loss() { for a in $(cut -d' ' -f2 tr.links | sort -u); do $I -t mangle -$1 PREROUTING -i $W -s $a -m statistic --mode random --probability 0.05 -j DROP; done; }
clean() { trap '' INT TERM HUP; rul D 2>/dev/null; [ -n "$C" ] && $C D 2>/dev/null; echo $l0 > $L; kill $P 2>/dev/null; }
trap clean EXIT; trap 'exit 1' INT TERM; trap '' HUP
# копии под своим именем: модуль, включая свою гонку, останавливает все vtrace из своей папки (17:22:46)
cp $M/bin/vtrace-$S tr-tcp; cp $M/bin/vtqrace-$S tr-quic; chmod 755 tr-tcp tr-quic
$V 3993 -c "exec /data/local/tmp/tr-tcp $W 5381 4 240 6" >> tr.race 2>&1 & P=$!
$V 3992 -c "exec /data/local/tmp/tr-quic $W 5382 8 250 16 1" >> tr.qrace 2>&1 & P="$P $!"
echo 1 > $L; rul I; [ -n "$C" ] && $C I; sleep $1; exit 0
