# sh qr.sh КРУГОВ "СТОЙКИ" — настоящий curl HTTP/3 через qrelay.py: рукопожатие и ответ целиком, рядом — простой 30 и 60 с. Группа 3981, мимо очереди модуля
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/vtqp; I="/system/bin/iptables -w 2"; G=3981; T=/data/data/com.termux/files; VG=$M/bin/vtgid-arm64
W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p'); PY="LD_LIBRARY_PATH=$T/usr/lib exec $T/usr/bin/python3"
ps -A -o ARGS | grep -q '[z]apret/scan.sh' && { echo "идёт проверка модуля"; exit 1; }
clean() { trap '' INT TERM HUP; $I -D OUTPUT -p udp --dport 443 -m owner --gid-owner $G -j ACCEPT 2>/dev/null; $I -t nat -D OUTPUT -m owner --gid-owner $G -j RETURN 2>/dev/null
 $I -t mangle -D VPN_ZAPRET -m owner --gid-owner $G -j RETURN 2>/dev/null; $I -t mangle -D OUTPUT -p udp -m owner --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000 2>/dev/null; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
$I -I OUTPUT 1 -p udp --dport 443 -m owner --gid-owner $G -j ACCEPT && $I -t nat -I OUTPUT 1 -m owner --gid-owner $G -j RETURN && $I -t mangle -I VPN_ZAPRET 1 -m owner --gid-owner $G -j RETURN && $I -t mangle -I OUTPUT 1 -p udp -m owner --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000 || exit 1
H=r4---sn-4g5edndz.googlevideo.com; C="$M/bin/curl -s -k --http3-only -o /dev/null"; U=https://$H/generate_204; O=$D/o; rm -rf /data/local/tmp/vtqp/o; mkdir $O; chmod 777 $O
ulimit -n 8192; $VG $G -c "echo \$\$ > $O/pid; $PY $D/qrelay.py $W $D $M/zapret2/blobs/quic_initial_www_google_com.bin 74 $2" > $O/relay 2>&1 & RL=$!; sleep 3; taskset -p c0 $(cat $O/pid) >/dev/null 2>&1
one() { echo "$1 $2 $3 $($C -m $4 $5 --connect-to $H:443:127.0.0.1:$6 -w '%{http_code} %{num_connects} %{time_appconnect} %{time_total} ; ' $7)" > $O/$1.$2.$3.$8; }
[ -n "$IDLE" ] && { n=0; for r in $2; do one I30 $r 0 66 "--rate 2/m" $((21040 + n)) "$U?[1-3]" 0 & one I60 $r 0 66 "--rate 1/m" $((21040 + n)) "$U?[1-2]" 0 & n=$((n + 1)); sleep 0.05; done; }
k=0; while [ $k -lt $1 ]; do P=""; n=0; for r in $2; do for m in 0 1 2; do one Q$m $r $k 4 "" $((21000 + 20 * m + n)) "$U" $k & P="$P $!"; sleep ${STEP:-0.35}; done; n=$((n + 1)); done; wait $P; k=$((k + 1)); done
kill $(cat $O/pid); wait; cat $O/Q* $O/I* 2>/dev/null; cat $O/relay
