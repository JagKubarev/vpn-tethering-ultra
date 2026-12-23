# ClientHello мал (X25519) / бол (группы по умолчанию: оба ключа) × тело запроса 600 Б / 3500 / 10000; своё имя стойки; через гонку
I=iptables; C=/data/local/tmp/m2curl; cp /data/adb/modules/vpn-to-hotspot-usb/bin/curl $C; chmod 755 $C
for z in 600 3500 10000; do head -c $z /dev/urandom > /data/local/tmp/m2b$z; chmod 644 /data/local/tmp/m2b$z; done
clean() { trap '' INT TERM HUP; $I -t nat -D OUTPUT -p tcp --dport 443 -m owner --uid-owner 2000 -j VTM2 2>/dev/null; $I -t nat -F VTM2; $I -t nat -X VTM2; rm -f $C /data/local/tmp/m2b600 /data/local/tmp/m2b3500 /data/local/tmp/m2b10000; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
$I -t nat -N VTM2; for a in 74.125.99.19 74.125.99.100 74.125.104.97; do $I -t nat -A VTM2 -d $a -p tcp -j REDIRECT --to-ports 5358; done
$I -t nat -I OUTPUT 1 -p tcp --dport 443 -m owner --uid-owner 2000 -j VTM2
for rep in 1 2 3 4; do p=""
 for r in 74.125.99.19:rr3---sn-u14g55-cj 74.125.99.100:rr4---sn-aj4g55-5v 74.125.104.97:rr1---sn-aj4g55-5w; do ip=${r%%:*}; h=${r#*:}.googlevideo.com
  for g in "мал --curves X25519" "бол"; do for z in 600 3500 10000; do set -- $g; n=$1; shift
   su 2000 -c "$C -sS -k -m 6 $* --rate 1800/h --data-binary @/data/local/tmp/m2b$z -o /dev/null -w '$n $z $ip %{http_code} %{num_connects} %{size_download} %{time_total}\n' --connect-to ::$ip:443 'https://$h/videoplayback?[1-2]' 2>&1" & p="$p $!"; sleep 0.2; done; done; done
 wait $p; done
