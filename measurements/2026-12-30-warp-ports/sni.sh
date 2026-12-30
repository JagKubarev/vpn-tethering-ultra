# sni.sh КРУГОВ «ИМЕНА» «ПОРТЫ» «РЕЖИМЫ» — второй usque на warp8: поднимается ли туннель и скорость с разным именем. Режим без = мимо обхода, об = с подделкой модуля
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; V=/data/local/tmp/vtsim; D8=$V/mq8; IF=warp8; TB=2998; PR=2961; C=$M/bin/curl; [ -x $C ] || C=curl; VG=$M/bin/vtgid-arm64; IP=$(command -v ip); UP=""
R="VPN_ZAPRET -p udp -d 162.159.198.0/23 -m owner --uid-owner 1000 --gid-owner 3999 -j RETURN"
rl() { iptables -w 5 -t mangle -D $R 2>/dev/null; [ "$1" = без ] && iptables -w 5 -t mangle -I ${R%% *} 1 ${R#* }; }
stop() { [ -n "$UP" ] && { kill $UP; sleep 0.4; kill -9 $UP; }; UP=""; $IP link del $IF; } 2>/dev/null
fin() { stop; rl; $IP rule del oif $IF lookup $TB pref $PR; $IP route flush table $TB; rm -rf $D8; } 2>/dev/null
trap fin EXIT; trap 'exit 1' INT TERM HUP
mkdir -p $D8; cp /data/adb/vpn_tether_warp/masque.json $D8/config.json; cp /data/local/tmp/vpn_tether_mq/usque $D8/usque; chown -R 1000:1000 $D8; chmod 700 $D8
A4=$(sed -n 's/.*"ipv4"[[:space:]]*:[[:space:]]*"\([0-9.]*\)".*/\1/p' $D8/config.json | head -1); $IP rule add oif $IF lookup $TB pref $PR
g() { $VG 3999 -c "$*" 2>/dev/null </dev/null; }
r=0; while [ $r -lt $1 ]; do r=$((r+1)); for p in $3; do for m in $4; do for n in $2; do
  rl $m; $IP tuntap add dev $IF mode tun user 1000
  $VG 3999 1000 3003,3999 -c "exec $D8/usque nativetun -c $D8/config.json -n $IF -I -m 1280 -P $p -s $n > $D8/log 2>&1" </dev/null >/dev/null 2>&1 & UP=$!
  $IP addr add $A4/32 dev $IF; $IP link set $IF mtu 1280 up; echo 2 > /proc/sys/net/ipv4/conf/$IF/rp_filter; $IP route replace default dev $IF table $TB
  i=0; t=""; while [ $i -lt 6 ] && [ -z "$t" ]; do t=$(g "$C -s -m 1.5 --interface $IF https://1.1.1.1/cdn-cgi/trace" | sed -n 's/^colo=//p'); i=$((i+1)); done
  s=-; [ -n "$t" ] && s=$(g "$C -s -o /dev/null -m 6 --interface $IF -w '%{speed_download}' 'https://speed.cloudflare.com/__down?bytes=8000000'" | awk '{printf "%.1f", $1*8/1e6}')
  echo "$r|$(date +%T)|$p|$m|$n|${t:-НЕТ}|проб $i|$s Мбит/с"; stop; done; done; done; done
