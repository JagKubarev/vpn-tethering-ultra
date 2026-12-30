# Proton напрямую: d — через обход (модульная стратегия), n — мимо обхода, w — через WARP. 4 попытки подряд на адрес (приёмы v6_long меняются)
V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; W=$(sed -n 's/^wan=//p' /data/adb/modules/vpn-to-hotspot-usb/status); O=/data/local/tmp/vt_pr30; mkdir -p $O; : > $O/r
R1="OUTPUT -m owner --gid-owner 3970 -j RETURN"; R2="OUTPUT -m owner --gid-owner 3971 -j RETURN"; R3="VPN_ZAPRET -m owner --gid-owner 3971 -j RETURN"
off() { for t in nat mangle; do iptables -t $t -D $R1; iptables -t $t -D $R2; done; iptables -t mangle -D $R3; rm -rf /data/local/tmp/vt_pr30 /data/local/tmp/pr.sh /data/local/tmp/vt_free.lst; } 2>/dev/null
trap off EXIT
for t in nat mangle; do iptables -t $t -I $R1; iptables -t $t -I $R2; done; iptables -t mangle -I $R3
u() { # группа вид метка url опции
 g=$1; k=$2; m=$3; url=$4; shift 4; i=1
 while [ $i -le 4 ]; do x=$($V $g -c "curl -4 -s -k -o /dev/null -m 5 $* -w '%{time_connect} %{time_appconnect} %{http_code} rc=%{exitcode}' $url"); echo "$k $m $i $x" >> $O/r; i=$((i+1)); done; }
S="proton.me account.proton.me mail.proton.me vpn-api.proton.me account.protonvpn.com protonvpn.com api.protonvpn.ch"
echo "$(date +%T) wan $W"
for h in $S; do ip=$(curl -s -m 8 -H 'accept: application/dns-json' "https://dns.google/resolve?name=$h&type=A" | sed 's/.*"data":"\([0-9.]*\)".*/\1/'); case $ip in [0-9]*.*) echo "$h $ip" >> $O/s;; *) echo "нет адреса $h";; esac; done
cat $O/s
while read -r h ip; do for z in "3970 d" "3971 n"; do u $z "сайт:$h" https://$h/ --resolve $h:443:$ip --interface $W & done; u 3970 w "сайт:$h" https://$h/ --resolve $h:443:$ip --interface warp1 & done < $O/s
wait
while read -r ip z; do u 3970 d "vpn:$ip" https://$ip/ --interface $W & u 3971 n "vpn:$ip" https://$ip/ --interface $W & u 3970 w "vpn:$ip" https://$ip/ --interface warp1 & done < /data/local/tmp/vt_free.lst
wait; date +%T
cat $O/r | sort
