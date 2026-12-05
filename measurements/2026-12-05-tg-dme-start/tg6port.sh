# Стенд 05.12: подмена порта IPv6 Telegram на 443 через свой nfqws2 (очередь 209, z_port443.lua).
# Аргумент: test — только проверка curl от root; иначе ещё перезапуск Telegram и запись (tgstart.sh port N).
U=10348; M=/data/adb/modules/vpn-to-hotspot-usb; DIR=/data/local/tmp/vtsim; Q=209
Z=$M/zapret2; B=$(ls $M/bin/nfqws2* 2>/dev/null | head -1)
NETS=$(tr -d '\r' < $M/warp/telegram.txt | grep -E '^[0-9a-f]+:')
ip -6 rule | grep -q "uidrange $U-$U lookup" || { echo "режим Telegram по IPv6 не включён — выхожу"; exit 1; }
hk() {  # -I / -D
	for n in $NETS; do
		ip6tables -t raw $1 OUTPUT -m owner --uid-owner $U -d $n -p tcp -j NFQUEUE --queue-num $Q --queue-bypass
		ip6tables -t mangle $1 INPUT -s $n -p tcp --sport 443 -j NFQUEUE --queue-num $Q --queue-bypass
	done
	ip6tables -t raw $1 OUTPUT -m owner --uid-owner 0 -d 2001:67c:4e8::/48 -p tcp -j NFQUEUE --queue-num $Q --queue-bypass
}
PID=""
stop() { hk -D 2>/dev/null; [ -n "$PID" ] && kill $PID 2>/dev/null; echo "стенд снят"; }
trap 'stop; exit' INT TERM HUP
echo "nfqws2: $B"
$B --qnum=$Q --uid=0:3998 --lua-init=@$Z/lua/zapret-lib.lua --lua-init=@$DIR/z_port443.lua \
	--in-range=a --out-range=a --payload=all --lua-desync=vt_port443 > $DIR/z_port443.log 2>&1 &
PID=$!; sleep 1
kill -0 $PID 2>/dev/null || { echo "nfqws2 не запустился:"; tail -5 $DIR/z_port443.log; exit 1; }
hk -I || { stop; exit 1; }
for p in 7909 5448 443; do
	printf "curl [f002::a]:%s  " $p; curl -s -o /dev/null -m 5 --interface warp0 -w "conn=%{time_connect} code=%{http_code}\n" "http://[2001:67c:4e8:f002::a]:$p/"
done
if [ "$1" != test ]; then sh $DIR/tgstart.sh port ${2:-20}; fi
ip6tables -t raw -nvxL OUTPUT | awk '/NFQUEUE/{s+=$1} END{print "в очередь исходящих:", s+0}'
ip6tables -t mangle -nvxL INPUT | awk '/NFQUEUE/ && /209/{s+=$1} END{print "в очередь входящих:", s+0}'
grep -c "vt_port443:" $DIR/z_port443.log; grep -iE "error|fail" $DIR/z_port443.log | head -3
stop
