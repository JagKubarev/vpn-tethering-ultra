I=iptables; C=/data/local/tmp/t2curl; cp /data/adb/modules/vpn-to-hotspot-usb/bin/curl $C; chmod 755 $C
head -c 3500 /dev/urandom > /data/local/tmp/t2b; chmod 644 /data/local/tmp/t2b
DEAD="74.125.99.19 74.125.104.97 173.194.165.2 74.125.13.132 74.125.99.100 74.125.99.3"
clean() { trap '' INT TERM HUP; $I -t nat -D OUTPUT -p tcp --dport 443 -m owner --uid-owner 2000 -j VTT2 2>/dev/null; $I -t nat -F VTT2; $I -t nat -X VTT2
 for a in $DEAD; do $I -t raw -D PREROUTING -s $a -p tcp --sport 443 -m length --length 81:900 -j DROP 2>/dev/null; done; rm -f $C /data/local/tmp/t2b; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
$I -t nat -N VTT2; for a in $DEAD; do $I -t nat -A VTT2 -d $a -p tcp -j REDIRECT --to-ports 5358; $I -t raw -I PREROUTING 1 -s $a -p tcp --sport 443 -m length --length 81:900 -j DROP; done
$I -t nat -I OUTPUT 1 -p tcp --dport 443 -m owner --uid-owner 2000 -j VTT2
for rep in 1 2 3; do p=""; for a in $DEAD; do su 2000 -c "$C -sS -k -m 12 --curves X25519 --data-binary @/data/local/tmp/t2b -o /dev/null -w 'ГЛУХО $a %{http_code} tls %{time_appconnect} всего %{time_total}\n' --connect-to ::$a:443 'https://r4---sn-4g5edndz.googlevideo.com/videoplayback?1' 2>&1" & p="$p $!"; sleep 0.4; done; wait $p; done
