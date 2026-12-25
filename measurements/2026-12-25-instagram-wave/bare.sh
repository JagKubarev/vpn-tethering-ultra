#!/system/bin/sh
# Волна Meta: настоящее имя и чужое, без обхода (3972) и через обход (3996), с разными ключами (кривыми) — кто отвечает. bare.sh; ~12 с
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; O="-m owner --uid-owner 0 --gid-owner"; T=/data/local/tmp/bare.$$; mkdir $T; C=$M/bin/curl
r1() { $I -t nat $1 OUTPUT $O 3972 -p tcp -j RETURN; $I -t mangle $1 VPN_ZAPRET $O 3972 -j RETURN; }
trap 'r1 -D 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP; r1 -I
echo "НАЧАЛО-Г $(date +%T)"; w=""
for n in 1 2 3; do for x in scontent-hel3-1.cdninstagram.com:31.13.72.53 www.instagram.com:57.144.74.192 www.facebook.com:57.144.14.1 www.instagram.com:157.240.205.63 ya.ru:31.13.72.53 ya.ru:157.240.205.63; do h=${x%%:*}; a=${x#*:}
 for c in X25519 P-256 X25519MLKEM768 X25519MLKEM768:X25519:P-256; do for g in 3972 3996; do [ $g = 3996 ] && [ $c != X25519 ] && continue
 ( o=$($M/bin/vtgid-arm64 $g -c "$C -sk --curves $c -o /dev/null -m 4 -w '%{http_code}/%{time_appconnect}' --resolve $h:443:$a https://$h/robots.txt"); echo "$h@$a $g $c $o" >> $T/r ) & w="$w $!"; done; done; done; sleep 1; done; wait $w
awk '{ k=$1" "($2==3972?"без_обхода":"через_модуль")" "$3; n[k]++; if ($4 ~ /^[1-9]/) { o[k]++; e[k]=$4 } } END { for (k in n) print "Г", k, o[k]+0 "/" n[k], e[k] }' $T/r | sort; echo "КОНЕЦ-Г $(date +%T)"
