# обрывы на ходу; $1 — bin-суффикс (arm64|arm)
M=/data/adb/modules/vpn-to-hotspot-usb; PATH=$PATH:$M/bin; export PATH; T=/data/local/tmp/vtfq; G=3997; P=18089; V=$M/bin/vtgid-$1
set -- $1 $(pidof vtfox-$1); Z=$2
f() { iptables -w 5 $1 OUTPUT $3 -p $2 --dport 2499 -m owner --gid-owner $G -j DROP; }
n() { iptables -w 5 -t nat $1 OUTPUT $2 -m owner --gid-owner $G -j RETURN; }
clean() { for x in $(pidof vtfq); do kill $x; done; f -D tcp 2>/dev/null; f -D udp 2>/dev/null; n -D 2>/dev/null; rm -f $T $T.*; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
chmod 755 $T $T.h3; n -I 1 || exit 1; : >$T.log
$V $G -c "SSL_CERT_FILE=$(tr '\0' '\n' </proc/$Z/environ | sed -n 's/^SSL_CERT_FILE=//p') exec $T run -root /data/adb/vpn_tether_fx -socks 127.0.0.1:$P -country DE -udp 127.0.0.1:18099=162.159.198.1:443" >>$T.log 2>&1 </dev/null &
i=0; while [ $i -lt 40 ] && ! grep -q 'READY\|ERROR' $T.log; do sleep 0.5; i=$((i+1)); done
g() { t0=$(cut -d. -f1 /proc/uptime); i=0; while [ $i -lt 5 ]; do r=$($V $G -c "curl -sk -m 15 -x socks5h://127.0.0.1:$P https://www.cloudflare.com/cdn-cgi/trace" | sed -n 's/^loc=//p'); [ -n "$r" ] && break; i=$((i+1)); done; echo "$1: ${r:-НЕТ}, попыток $((i+1)), $(($(cut -d. -f1 /proc/uptime)-t0)) с"; }
h() { echo "UDP $1: $($V $G -c "$T.h3 $H" 2>&1 | head -2 | tr '\n' ' ' | cut -c1-150)"; }
H="127.0.0.1:18099"
g "TCP открыт"; h "по TCP"
f -I tcp 1; g "TCP пропал на ходу"; h "по QUIC"
f -D tcp; f -I udp 1; g "UDP пропал, TCP ожил"; h "снова по TCP"
f -D udp
sed 's/[Bb]earer.*//' $T.log | cut -c1-150
