# слепое A/B на живом просмотре: минута гонка, минута малое окно; 12 мин. Сам за собой убирает
D=/data/local/tmp/ab1222; I=iptables; mkdir -p $D; cd $D || exit 1; rm -f done; echo $$ > pid
N='net 74.125.0.0/16 or net 173.194.0.0/16 or net 172.217.0.0/16 or net 172.253.0.0/16 or net 142.250.0.0/15'
clean() { trap '' INT TERM HUP; while $I -t nat -D VPN_YT_RACE -j VTAB 2>/dev/null; do :; done; $I -t nat -F VTAB 2>/dev/null; $I -t nat -X VTAB 2>/dev/null; kill $T1 $T2 2>/dev/null; rm -f pid; chmod 644 *; touch done; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
timeout 735 tcpdump -i rmnet_data1 -n -s 100 -w h.pcap "tcp port 443 and ($N)" 2>/dev/null & T1=$!
timeout 735 tcpdump -i rmnet_data1 -n -s 0 -w o.pcap "tcp dst port 443 and greater 300 and ($N)" 2>/dev/null & T2=$!
$I -t nat -N VTAB; : > modes; s=0
while [ $s -lt 12 ]; do
  $I -t nat -F VTAB; m=race; [ $((s%2)) = 1 ] && { m=okno; $I -t nat -A VTAB -j ACCEPT; }
  echo "$(date +%s) $m" >> modes; e=$(($(date +%s)+60))
  while [ $(date +%s) -lt $e ]; do $I -t nat -C VPN_YT_RACE -j VTAB 2>/dev/null || $I -t nat -I VPN_YT_RACE 1 -j VTAB 2>/dev/null; sleep 2; done
  s=$((s+1)); done
