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
O=$(getent hosts proof.ovh.net 2>/dev/null | awk '{print $1}' | grep -v : | head -1); [ -n "$O" ] || O=$(ping -c1 -W2 proof.ovh.net | sed -n 's/^PING [^(]*(\([0-9.]*\)).*/\1/p'); echo "OVH ${O:-?}"
spd() { $C "curl -s -k -m 20 -o /dev/null -w '$1: %{http_code} %{size_download} Б %{time_total} с %{speed_download} Б/с\n' $2 --resolve proof.ovh.net:443:$O https://proof.ovh.net/files/10Mb.dat"; }
K=$($W show $I peers); LP=$($W show $I listen-port)
dr() { awk -v a=$(printf %04X $LP) -v b=$(printf %04X 18091) 'FNR>1{split($2,x,":"); if(x[2]==a) p+=$NF; if(x[2]==b) q+=$NF} END{printf "   потеряно в сокетах: туннель %d, vtfox %d\n",p,q}' /proc/net/udp /proc/net/udp6; }
ip rule add to ${E%:*} lookup 3996 pref 2969; dr
for k in 1 2 3; do
$W set $I peer $K endpoint 127.0.0.1:18091; ping -I $I -c 3 -i 0.3 -W 2 1.1.1.1 >/dev/null; spd "Proton в Firefox" "--interface $I"; dr
$W set $I peer $K endpoint $E; ping -I $I -c 3 -i 0.3 -W 2 1.1.1.1 >/dev/null; spd "Proton в WARP" "--interface $I"
done; ip rule del to ${E%:*} lookup 3996 pref 2969
echo "--- журнал"; cat fxw.log; $W show $I | grep -E "handshake|transfer"; rm -f fxp9 fxp0 fxz
