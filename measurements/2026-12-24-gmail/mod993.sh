#!/system/bin/sh
# Проверка правки в модуле: IMAP Gmail через очередь модуля (группа 3986) и без обхода (3985 — правило сторожа gmw2.sh). ~30 с
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/m993; mkdir -p $T; R="OUTPUT -p tcp -m owner --uid-owner 0 --gid-owner 3986 -j RETURN"
trap 'iptables -w 2 -t nat -D $R 2>/dev/null; rm -rf $T' EXIT; iptables -w 2 -t nat -I $R
g() { $M/bin/vtgid-arm64 $1 -c "$M/bin/curl -s -k -o /dev/null -m 5 --resolve $2:$3:$4 -w '%{time_connect}/%{time_appconnect}' https://$2:$3/"; }
c() { iptables -w 2 -t mangle -L VPN_ZAPRET -nvx | awk '/dpt:993/ {p+=$1; n++} END {print n " правил, " p " пакетов"}'; }
echo "до: $(c)"
for k in 1 2 3 4; do for a in 64.233.162.108 74.125.131.108 142.251.1.108 173.194.222.108 209.85.233.108; do
 ( o=$(g 3986 imap.gmail.com 993 $a); echo "модуль $a $o" > $T/$k.$a.m ) & ( o=$(g 3985 imap.gmail.com 993 $a); echo "без $a $o" > $T/$k.$a.r ) & done; wait; done
cat $T/* | sort | awk '{split($3,x,"/"); k=$1" "$2; n[k]++; if (x[2]+0>0) {ok[k]++; s[k]+=x[2]} if (x[1]+0>0) c[k]++} END{for(i in n) printf "%s TCP %d/%d TLS %d/%d %.2f с\n", i, c[i], n[i], ok[i], n[i], ok[i]?s[i]/ok[i]:0}' | sort
b=$(c); echo "после: $b"
for h in imap.yandex.ru imap.mail.ru outlook.office365.com; do a=$(ping -c1 -W2 $h | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'); echo "$h $a $(g 3986 $h 993 $a)"; done; echo "после чужих 993 (должно не вырасти): $(c)"
