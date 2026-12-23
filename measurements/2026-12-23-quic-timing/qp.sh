# sh qp.sh КРУГОВ ПАУЗА ВАРИАНТЫ "СТОЙКИ" — готовит Initial (curl, один раз) и правила, запускает qp.py. Группа 3981, мимо очереди модуля
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/vtqp; I="/system/bin/iptables -w 2"; G=3981; T=/data/data/com.termux/files; VG=$M/bin/vtgid-arm64
W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p'); PY="LD_LIBRARY_PATH=$T/usr/lib exec $T/usr/bin/python3"
ps -A -o ARGS | grep -q '[z]apret/scan.sh' && { echo "идёт проверка модуля"; exit 1; }
if [ ! -s $D/ini.bin ]; then
 cat > $D/cap.py <<'E'
import socket,struct,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',21443)); s.settimeout(3); seen={}
try:
    while 1:
        d,a=s.recvfrom(2048)
        if d[0]&0xf0==0xc0 and a not in seen: seen[a]=d
except OSError: pass
open('/data/local/tmp/vtqp/ini.bin','wb').write(b''.join(struct.pack('>H',len(d))+d for d in seen.values())); print('собрано',len(seen))
E
 sh -c "$PY $D/cap.py" & cp_=$!; sleep 0.7; H=r4---sn-4g5edndz.googlevideo.com; n=0
 while [ $n -lt 60 ]; do $M/bin/curl -s -o /dev/null -m 0.4 --http3-only --connect-to $H:443:127.0.0.1:21443 https://$H/generate_204 & n=$((n + 1)); [ $((n % 10)) = 0 ] && sleep 0.5; done; wait $cp_
fi
clean() { trap '' INT TERM HUP; $I -D OUTPUT -p udp --dport 443 -m owner --gid-owner $G -j ACCEPT 2>/dev/null; $I -t nat -D OUTPUT -m owner --gid-owner $G -j RETURN 2>/dev/null
 $I -t mangle -D VPN_ZAPRET -m owner --gid-owner $G -j RETURN 2>/dev/null; $I -t mangle -D OUTPUT -p udp -m owner --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000 2>/dev/null; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
$I -I OUTPUT 1 -p udp --dport 443 -m owner --gid-owner $G -j ACCEPT && $I -t nat -I OUTPUT 1 -m owner --gid-owner $G -j RETURN && $I -t mangle -I VPN_ZAPRET 1 -m owner --gid-owner $G -j RETURN && $I -t mangle -I OUTPUT 1 -p udp -m owner --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000 || exit 1
ulimit -n 8192; $VG $G -c "$PY $D/qp.py $W $D $M/zapret2/blobs/quic_initial_www_google_com.bin $1 $2 $3 $4"
