# h3.sh КУДА КРУГОВ — MASQUE по HTTP/2 на строгом выходе. Одновременно не больше двух: один на 443, другой на 4443
# 1 сам модуль (группа 3999, очередь 200); 2 мимо; 3 весь исходящий кроме пустых ACK; 4 исходящий до первого ответа сервера с данными
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/h2; O=$1; K=0x08000000/0x08000000; I="iptables -w 5"; V=$M/bin/vtgid-arm64; N=162.159.198.0/23
cd $D; mkdir -p u; cp /data/local/tmp/usque/config.json u/; cp /data/local/tmp/vpn_tether_mq/usque u/uqb; chown -R 1000:1000 u; chmod 755 u u/uqb
C() { for l in 2 3 4; do g="-m owner --gid-owner 397$l"; $I -t nat $1 OUTPUT -p tcp $g -j RETURN; $I $1 OUTPUT -p tcp $g -j ACCEPT; $I -t mangle $1 VPN_ZAPRET $g -j RETURN; done; }
J="-j NFQUEUE --queue-bypass --queue-num"
L() { # -I/-D дорожка порт
 X="-t mangle $1 POSTROUTING -p tcp -d $N --dport $3 -m owner --gid-owner 397$2"; Y="-t mangle $1 PREROUTING -p tcp -s $N --sport $3"
 [ $2 = 1 ] && return; $I $Y -j ACCEPT; [ $2 = 2 ] && return
 [ $2 = 3 ] && $I $X $J 32$2 || $I $X -m connmark ! --mark $K $J 32$2; $I $X --tcp-flags ALL ACK -m length --length 0:52 -j ACCEPT
 [ $3 = 443 ] && for f in "SYN,ACK SYN,ACK" "FIN FIN" "RST RST"; do $I $Y --tcp-flags $f $J 32$2; done; $I $Y -m length --length 100:65535 -j CONNMARK --set-xmark $K; }
kl() { for p in $(pidof uqb); do cat /proc/$p/cmdline | tr '\0' ' ' | grep -q "/tmp/h2/u/.* -p $1" && kill $p; done; }
off() { trap '' EXIT; for l in 1 2 3 4; do for p in 443 4443; do L -D $l $p; done; done; C -D; kl 28; for f in p.n*; do kill $(cat $f); done; rm -rf p.* u up; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; C -I
q0=$(for p in $(pidof nfqws2 nfqws2-arm64); do cat /proc/$p/cmdline | tr '\0' '\n' | grep -qx -- --qnum=200 && echo $p; done | head -1); B=$(readlink /proc/$q0/exe)
for l in 3 4; do cat /proc/$q0/cmdline | tr '\0' '\n' | tail -n +2 | grep -vE '^--(daemon|pidfile)' | sed "s/^--qnum=200$/--qnum=32$l/" > a.$l
 ( IFS='
'; set -f; exec $B $(cat a.$l) ) > n.$l 2>&1 < /dev/null & echo $! > p.n$l; done; sleep 2; for l in 3 4; do kill -0 $(cat p.n$l) || tail -2 n.$l; done
cpu() { [ -f p.n$1 ] && cut -d' ' -f14,15 /proc/$(cat p.n$1)/stat | { read -r a b; echo $((a+b)); } || echo 0; }
H=$(sed -n 's/^WARP_MQ_H2SNIS="\([^ "]*\).*/\1/p' $M/lib/warp.sh); T=https://speed.cloudflare.com; head -c 3000000 /dev/zero > up; chmod 644 up
one() { l=$1; pt=$2; s=$((28000+l*10+pt%440)); s=$((28800+l*10)); [ $pt = 443 ] && s=$((s+1)); G=397$l; [ $l = 1 ] && G=3999; x="--socks5-hostname 127.0.0.1:$s"; L -I $l $pt; c0=$(cpu $l)
 $V $G 1000 3003,3005,$G -c "exec $D/u/uqb socks -c $D/u/config.json -b 127.0.0.1 -p $s -P $pt --http2 -s $H" > uq.$l.$pt 2>&1 < /dev/null &
 t=""; i=0; while [ $i -lt 7 ] && [ -z "$t" ]; do sleep 0.7; t=$(curl -s $x -m 2 https://www.cloudflare.com/cdn-cgi/trace | grep colo=); i=$((i+1)); done
 d=""; u=""; [ -n "$t" ] && { F=https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.js; z=""; for i in 1 2 3 4 5 6 7 8; do z="$z -o /dev/null $F?$i"; done
 d=$(timeout 6 curl -s $x -w '%{stderr}%{size_download} %{time_starttransfer} %{time_total}\n' $z 2>&1 | grep -E '^[0-9]+ ' | awk '{ if (NR==1) f=$2; b+=$1; t+=$3; if ($2>m) m=$2; n++ } END { printf "%d файлов, %.1f Мбит/с, первый байт %.2f, худший %.2f", n, t ? b*8/t/1e6 : 0, f, m }')
 u=$(curl -s $x -m 6 --http1.1 -H 'Expect:' --data-binary @up -o /dev/null -w '%{size_upload} %{time_total} %{http_code}' https://www.cloudflare.com/x); }
 echo "$l|$pt|${t:-НЕТ}|$i|$d|$u|цп $(( $(cpu $l) - c0 ))|сброс $(grep -c 'reset by peer' uq.$l.$pt)|$(date +%T)" >> $O; kl $s; L -D $l $pt; }
ex() { echo "# $(date +%T) $($V 3998 -c "curl -s -m 5 'http://ip-api.com/line/?fields=as'" </dev/null) $(dumpsys battery | grep level)" >> $O; }
ex; k=0; while [ $k -lt $2 ]; do for z in "1 4" "4 3" "3 1"; do set -- $1 $2 $z; one $3 443 & w=$!; one $4 4443 & wait $w $!; done; k=$((k+1)); done; ex; echo "# КОНЕЦ" >> $O
