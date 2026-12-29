# fr.sh on|off — стенд мимо отказов модуля молчащим фронтам (только порты 41000-44999, gid 3999)
a=-D; [ "$1" = on ] && a=-I; iptables -w 5 $a OUTPUT -p tcp --sport 41000:44999 -m owner --gid-owner 3999 -j ACCEPT
[ "$1" = on ] && { iptables -S | grep -iE "reject" | grep -vE "udp" | head -12; iptables -w 5 -t nat -S OUTPUT | head -5; }
