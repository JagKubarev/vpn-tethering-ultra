#!/system/bin/sh
# Волна Википедии: через модуль с его стратегией (3996), 3 адреса, круги по 4 одновременных + контроль без приёма (3972 мимо обхода). Замеры — wk.txt
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; I="iptables -w 5"; T=/data/local/tmp/wk.$$; mkdir $T; chmod 777 $T; O="-p tcp -m owner --gid-owner 3972 -j RETURN"
trap '$I -t nat -D OUTPUT $O; $I -t mangle -D VPN_ZAPRET $O; rm -rf $T' EXIT; $I -t nat -I OUTPUT $O; $I -t mangle -I VPN_ZAPRET $O
date +%T; grep -E "^ipwave=" $M/status; tr '\0' '\n' < /proc/$(pgrep -f "nfqws2.*--qnum=200" | head -1)/cmdline | grep -c "vt_long_hello"
r=0; while [ $r -lt 5 ]; do r=$((r+1)); w=""; : > $T/r
 for a in 185.15.59.224 185.15.58.224 208.80.154.224; do for g in 3996 3996 3996 3996 3972; do
  ( c=$($V $g -c "curl -sk -o /dev/null -m 5 -w '%{http_code}' --resolve ru.wikipedia.org:443:$a https://ru.wikipedia.org/robots.txt"); [ "${c:-000}" != 000 ] && k=1 || k=0; echo "$g $a $k" >> $T/r ) & w="$w $!"; done; done; wait $w
 echo "круг $r $(date +%T) $(awk '{n[$1" "$2]++; o[$1" "$2]+=$3} END{for(i in n) printf "%s %d/%d; ",i,o[i],n[i]}' $T/r | sed 's/3996/модуль/g; s/3972/без_приёма/g')"; done
grep ^ipwave= $M/status; rm -f /data/local/tmp/wk.sh
