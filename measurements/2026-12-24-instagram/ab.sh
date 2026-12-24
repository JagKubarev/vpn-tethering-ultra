#!/system/bin/sh
# Instagram напрямую после входа: перезапуск, по очереди QUIC как есть / закрыт (REJECT для uid). sh ab.sh СЕК вариант...  (asis | noq)
[ "$(id -u)" = 0 ] || exit 1
U=10613; D=/data/local/tmp/igab; mkdir -p $D; T=$1; shift; Q="OUTPUT -p udp --dport 443 -m owner --uid-owner $U -j REJECT"
trap 'while iptables -w 2 -D $Q 2>/dev/null; do :; done; kill $TP 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
n=0; for v in "$@"; do n=$((n+1)); while iptables -w 2 -D $Q 2>/dev/null; do :; done
  [ $v = noq ] && iptables -w 2 -I $Q
  am force-stop com.instagram.android; sleep 1
  tcpdump -i any -s 200 -w $D/$n.$v.pcap '(port 443 or port 80) and (net 57.144.0.0/14 or net 157.240.0.0/16 or net 31.13.0.0/16 or net 163.70.128.0/17 or net 185.60.216.0/22 or net 179.60.192.0/22)' >/dev/null 2>&1 & TP=$!; sleep 0.7
  monkey -p com.instagram.android -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1; sleep 6; screencap -p $D/$n.$v.a.png; sleep $((T-6)); screencap -p $D/$n.$v.b.png
  echo "$n $v $(date +%T) $(dumpsys window | grep mCurrentFocus | sed 's/.* u0 //')"; kill -INT $TP; sleep 0.4
done; chmod 755 $D; chmod 644 $D/*
