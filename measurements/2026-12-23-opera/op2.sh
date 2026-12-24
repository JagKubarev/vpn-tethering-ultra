#!/system/bin/sh
# Живы ли серверы Opera: 407 (просит логин) напрямую и через WARP. Группа 3970, правило снимается само. sh op2.sh; список — vt_op.lst рядом
V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; G=3970; L=/data/local/tmp/vt_op.lst; O=/data/local/tmp/vt_oo; : > $O
W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1); R="OUTPUT -m owner --gid-owner $G -j RETURN"
iptables -t nat -I $R; trap 'iptables -t nat -D $R; rm -f $O $L' EXIT
echo "$(date +%T) интерфейс $W, оператор $(getprop gsm.operator.alpha), адресов $(wc -l < $L)"
q() { r=$($V $G -c "curl -s -k -o /dev/null -m 6 --connect-timeout 4 --interface $3 -x https://$2:443 --proxy-insecure -w '%{http_connect} %{exitcode}' https://www.example.com/"); echo "$1 $2 $r" >> $O; }
n=0; for a in $(cat $L); do q прямо $a $W </dev/null & q warp $a warp0 </dev/null & n=$((n+1)); [ $((n%25)) = 0 ] && wait; done; wait
awk '{t[$1]++; if($3==407){k[$1]++; if($1=="прямо")l=l" "$2}} END{for(i in t) print i, k[i]+0 " из " t[i]; print "живые напрямую:" l}' $O
