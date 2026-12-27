# fxw.sh <сек> <mtu> — AmneziaWG (Proton) внутри Firefox VPN: свой vtfox с -udp, туннель warp9; рядом — vtfox модуля
cd /data/local/tmp; N=${1:-60}; MT=${2:-1280}; B=/data/adb/modules/vpn-to-hotspot-usb/bin; I=warp9; E=169.150.218.65:51820; W=$B/awg-arm64; T=/data/adb/vt-fxw
off() { ip rule del oif $I lookup 3994 pref 2969 2>/dev/null; kill $P 2>/dev/null; kill $(pgrep -f "socks 127.0.0.1:18090 ") 2>/dev/null; sleep 1; ip link del $I 2>/dev/null; rm -rf $T fxw.conf; }
trap off EXIT
mkdir -m 700 $T; cp /data/adb/vpn_tether_fx/session.json /data/adb/vpn_tether_fx/servers.json /data/adb/vpn_tether_fx/pass.jwt $T/ 2>/dev/null; chmod 755 vtfox-t
su -g 3991 0 -c "SSL_CERT_FILE=/data/local/tmp/vpn_tether_op_ca.pem exec /data/local/tmp/vtfox-t run -root $T -socks 127.0.0.1:18090 -country DE -udp 127.0.0.1:18091=$E -tz $(date +%z)" </dev/null >fxw.log 2>&1 &
for i in $(seq 1 25); do grep -qE "READY|ERROR" fxw.log && break; sleep 1; done; cat fxw.log
$B/amneziawg-go-arm64 -f $I >/dev/null 2>&1 & P=$!
sleep 1.5; $W setconf $I fxw.conf; ip rule add oif $I lookup 3994 pref 2969; ip addr add 10.2.0.2/32 dev $I; ip link set $I mtu $MT up; ip route add default dev $I table 3994
C="su -g 3999 0 -c"
for i in 1 2 3 4 5; do $C "curl -s -k -m 6 --interface $I https://1.1.1.1/cdn-cgi/trace" | grep -E '^(ip|loc)=' | sed 's/^ip=.*/ip ок/' | tr '\n' ' ' | grep . && break; done
$W show $I | grep -E "handshake|transfer"
ping -I $I -c $((N*2)) -i 0.5 -W 3 1.1.1.1 > fxp9 & p1=$!
ping -I warp0 -c $((N*2)) -i 0.5 -W 3 1.1.1.1 > fxp0 & p0=$!; wait $p1 $p0
echo "Firefox+AWG: $(tail -2 fxp9 | tr '\n' ' ')"; echo "warp0: $(tail -2 fxp0 | tr '\n' ' ')"
O=$(getent hosts proof.ovh.net 2>/dev/null | awk '{print $1}' | grep -v : | head -1); [ -n "$O" ] || O=$(ping -c1 -W2 proof.ovh.net | sed -n 's/^PING [^(]*(\([0-9.]*\)).*/\1/p'); echo "OVH ${O:-?}"
spd() { $C "curl -s -k -m 20 -o /dev/null -w '$1: %{http_code} %{size_download} Б %{time_total} с %{speed_download} Б/с\n' $2 --resolve proof.ovh.net:443:$O https://proof.ovh.net/files/10Mb.dat"; }
for m in $MT 1420 $MT 1420; do ip link set $I mtu $m; spd "AWG в Firefox, MTU $m" "--interface $I"; done; ip link set $I mtu $MT
spd "Firefox TCP" "-x socks5h://127.0.0.1:18090"; spd "WARP" "--interface warp0"
ping -I $I -c 40 -i 0.25 -W 3 1.1.1.1 > fxph & h=$!; sleep 3; kill -HUP $(pgrep -f "socks 127.0.0.1:18090 "); wait $h
echo "обрыв соединения с сервером на 3-й с: $(grep 'packet loss' fxph), дыра $(sed -n 's/.*icmp_seq=\([0-9]*\).*/\1/p' fxph | awk 'NR>1&&$1-p-1>m{m=$1-p-1}{p=$1}END{print m*0.25" с"}')"; rm -f fxph
echo "--- журнал"; cat fxw.log; $W show $I | grep -E "handshake|transfer"; rm -f fxp9 fxp0 fxz
