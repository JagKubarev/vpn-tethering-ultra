# root: правила по адресам; сами запросы — от shell
H=r4---sn-4g5edndz.googlevideo.com; I=iptables
clean() { trap '' INT TERM HUP; $I -t nat -D VPN_YT_RACE -j VTP2 2>/dev/null; $I -t nat -F VTP2; $I -t nat -X VTP2; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
$I -t nat -N VTP2
$I -t nat -I VPN_YT_RACE 1 -j VTP2
ips=$(grep -v ^0.0 /data/local/tmp/vpn_tether_ytramp.list | awk -F'[./]' 'NR%3==0{print $1"."$2"."$3"."$4+4}' | head -16)
for ph in 0 1 0 1; do
  $I -t nat -F VTP2; n=0; j=""
  for ip in $ips; do n=$((n+1)); [ $((n%2)) = $ph ] && $I -t nat -A VTP2 -d $ip -j ACCEPT; done
  n=0; p=""
  for ip in $ips; do n=$((n+1)); w=race; [ $((n%2)) = $ph ] && w=okno
    su 2000 -c "curl -sk -m 7 -o /dev/null -w '$w $ip %{http_code} %{time_appconnect}\n' --resolve $H:443:$ip https://$H/generate_204" & p="$p $!"; sleep 0.6; done
  wait $p
  $I -t nat -L VTP2 -nvx | awk '/ACCEPT/{s+=$1} END{print "# мимо гонки", s}'
done
$I -t mangle -L VPN_YT_RAMP -nvx | awk '/NFQUEUE/{s+=$1} END{print "# в малое окно", s}'
