# pf.sh КУДА — dnsproxy (HTTP/2) к закрытым по IP DoH: 1 — нынешний профиль (2 приёма), 2 — третьим длина+разрез и сброс, 3 — то же, но очередь видит первые 40 пакетов, как у модуля
cd /data/local/tmp/dh2; M=/data/adb/modules/vpn-to-hotspot-usb; Z=$M/zapret2; O=$1; D=/data/local/tmp/dh2/pf; [ -d $D ] && exit 1; mkdir -p $D; I="iptables -w 5"; BB=/data/adb/ksu/bin/busybox; [ -x $BB ] || BB=/data/adb/magisk/busybox; W=$(sed -n 's/^wan=//p' $M/status); : > $O
R() { echo "-p tcp --dport 443 -m owner --gid-owner 397$1"; }
CB="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"
rl() { for l in 1 2 3; do c=""; c="$CB"; $I -t mangle $1 OUTPUT $(R $l) -j CONNMARK --set-xmark 0x0800000$l; $I -t mangle $1 POSTROUTING -o $W $(R $l) $c -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 32$l --queue-bypass
 $I -t mangle $1 PREROUTING -i $W -p tcp --sport 443 -m connmark --mark 0x0800000$l -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:15 -j NFQUEUE --queue-num 32$l --queue-bypass
 $I -t mangle $1 VPN_ZAPRET -m connmark --mark 0x0800000$l -j RETURN; $I -t nat $1 OUTPUT -m owner --gid-owner 397$l -j RETURN; $I $1 OUTPUT -m owner --gid-owner 397$l -j ACCEPT; done; }
off() { trap '' EXIT; for f in $D/pid.*; do kill $(cat $f); done; rl -D; rm -rf $D; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; rl -I
b() { echo "--blob=$1:@$Z/blobs/$2.bin"; }
B="--lua-init=@$Z/lua/zapret-lib.lua --lua-init=@$Z/lua/zapret-antidpi.lua --lua-init=@$Z/lua/zapret-auto.lua --lua-init=@$Z/lua/custom_funcs.lua --lua-init=@$Z/lua/vpn-tether.lua $(b vm tls_clienthello_max_ru) $(b vs stun) $(b vh legacy_default_http)"
B="$B $(b vt_v6_max tls_clienthello_max_ru) $(b vt_v6_stun stun) $(b vt_v6_http legacy_default_http)"
a=$(for p in $(pidof nfqws2-arm64); do grep -q qnum=200 /proc/$p/cmdline && tr '\0' '\n' < /proc/$p/cmdline; done | awk '/domains=dns.google/{f=1;next} f&&/^--new/{exit} f' | tr '\n' ' ')
for l in 1 2 3; do $M/bin/nfqws2-arm64 --qnum=32$l --uid=0:3998 --bind-fix4 $B --filter-tcp=443 --filter-l7=tls $a > $D/nq.$l 2>&1 & echo $! > $D/pid.n$l; done; sleep 1
for l in 1 2 3; do kill -0 $(cat $D/pid.n$l) 2>/dev/null || { echo "nfqws2 $l упал $(tail -3 $D/nq.$l)" >> $O; exit 1; }; done
dq() { t=0; $BB printf "\\022\\064\\001\\000\\000\\001\\000\\000\\000\\000\\000\\000\\$($BB printf '%03o' ${#2})$2\\007example\\003com\\000\\000\\001\\000\\001" > $D/q.$1; : > $D/a.$1; $BB nc -u -w 13 127.0.0.1 $1 < $D/q.$1 > $D/a.$1 2>/dev/null & np=$!; while [ ! -s $D/a.$1 ] && [ $t -lt 120 ]; do sleep 0.1; t=$((t+1)); done; kill $np 2>/dev/null; rc=$($BB od -An -tu1 -N4 $D/a.$1 | $BB awk '{print $4%16}'); echo "${rc:--}:$t"; }
job() { P=$((5500+$1*10+$2)); $M/bin/vtgid-arm64 397$1 -c "SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts exec $M/bin/dnsproxy-arm64 -l 127.0.0.1 -p $P --timeout=10s -b 77.88.8.8:53 -u https://$3/dns-query" > $D/dp.$1$2 2>&1 & echo $! > $D/pid.d$1$2; sleep 1.5; r=""; k=0; while [ $k -lt 130 ]; do r="$r $(dq $P a$k)"; sleep 0.1; k=$((k+1)); case $k in 6) case "$r" in *" 0:"*|*" 3:"*) ;; *) break;; esac;; 100) sleep 30;; esac; done; echo "$1 $3$r" >> $O; }
job 1 1 dns.magicdns.ru & w=$!; job 2 1 dns.google & w="$w $!"; job 3 1 dns.bezmezhau.com & w="$w $!"; wait $w; echo КОНЕЦ >> $O; grep -hc "exchange failed" $D/dp.* >> $O
