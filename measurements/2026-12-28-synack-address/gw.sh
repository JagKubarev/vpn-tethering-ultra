# gw.sh — сторож рядом с tgr.sh: раз в ~15 с открыто (gid 3998) Google на 6 адресах, youtubei не нужен (закрыт по имени), Fastly на 2; пишет, пока жив tgr
cd /data/local/tmp/un; V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; O=gw.log; : > $O
echo "# порядок: google 142.251.152.119 150.119 151.119 153.119 172.217.112.4 172.217.116.4 | python.org 151.101.128.223 151.101.0.223" >> $O
while pgrep -f "tgr.s[h]" >/dev/null; do
 if iptables -w 5 -t nat -S OUTPUT | grep -q 3998; then rm -f g.*; i=0; w=""
  for x in www.google.com=142.251.152.119 www.google.com=142.251.150.119 www.google.com=142.251.151.119 www.google.com=142.251.153.119 www.google.com=172.217.112.4 www.google.com=172.217.116.4 www.python.org=151.101.128.223 www.python.org=151.101.0.223; do i=$((i+1)); h=${x%%=*}; a=${x#*=}
   ( c=$($V 3998 -c "curl -s -k -o /dev/null -m 4 --resolve $h:443:$a -w '%{http_code}' https://$h/generate_204" </dev/null); [ "$c" = 000 ] && echo . > g.$i || echo 1 > g.$i ) & w="$w $!"; done; wait $w
  s=""; for i in 1 2 3 4 5 6 7 8; do s="$s$(cat g.$i)"; done; echo "$(date +%T) $s" >> $O; fi; sleep 12; done; echo "$(date +%T) КОНЕЦ" >> $O
