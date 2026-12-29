# h5.sh КУДА КРУГОВ — MASQUE по HTTP/2, все 4 дорожки одновременно на порту 4443
# 1 сам модуль (группа 3999, очередь 200); 2 мимо; 3 весь исходящий кроме пустых ACK; 4 исходящий до первого ответа сервера с данными
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/h2; O=$1; K=0x08000000/0x08000000; I="iptables -w 5"; V=$M/bin/vtgid-arm64; N=162.159.198.0/23
cd $D; mkdir -p u; cp /data/local/tmp/usque/config.json u/; cp /data/local/tmp/vpn_tether_mq/usque u/uqb; chown -R 1000:1000 u; chmod 755 u u/uqb
C() { for l in 2 3 4; do g="-m owner --gid-owner 397$l"; $I -t nat $1 OUTPUT -p tcp $g -j RETURN; $I $1 OUTPUT -p tcp $g -j ACCEPT; $I -t mangle $1 VPN_ZAPRET $g -j RETURN; done; }
J="-j NFQUEUE --queue-bypass --queue-num"
L() { X="-t mangle $1 POSTROUTING -p tcp -d $N --dport 4443 -m owner --gid-owner 397"; Y="-t mangle $1 PREROUTING -p tcp -s $N --sport 4443"
 $I $Y -j ACCEPT; $I $Y -m length --length 100:65535 -j CONNMARK --set-xmark $K
 $I ${X}3 $J 323; $I ${X}4 -m connmark ! --mark $K $J 324; for l in 3 4; do $I $X$l --tcp-flags ALL ACK -m length --length 0:52 -j ACCEPT; done; }
kl() { for p in $(pidof uqb); do cat /proc/$p/cmdline | tr '\0' ' ' | grep -q "/tmp/h2/u/.* -p $1" && kill $p; done; }
off() { trap '' EXIT; L -D; C -D; kl 28; for f in p.n*; do kill $(cat $f); done; rm -rf p.* u up; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP; C -I; L -I
q0=$(for p in $(pidof nfqws2 nfqws2-arm64); do cat /proc/$p/cmdline | tr '\0' '\n' | grep -qx -- --qnum=200 && echo $p; done | head -1); B=$(readlink /proc/$q0/exe)
for l in 3 4; do cat /proc/$q0/cmdline | tr '\0' '\n' | tail -n +2 | grep -vE '^--(daemon|pidfile)' | sed "s/^--qnum=200$/--qnum=32$l/" > a.$l
 ( IFS='
'; set -f; exec $B $(cat a.$l) ) > n.$l 2>&1 < /dev/null & echo $! > p.n$l; done; sleep 2; for l in 3 4; do kill -0 $(cat p.n$l) || tail -2 n.$l; done
cpu() { [ -f p.n$1 ] && cut -d' ' -f14,15 /proc/$(cat p.n$1)/stat | { read -r a b; echo $((a+b)); } || echo 0; }
H=$(sed -n 's/^WARP_MQ_H2SNIS="\([^ "]*\).*/\1/p' $M/lib/warp.sh); T=https://speed.cloudflare.com; head -c 3000000 /dev/zero > up; chmod 644 up
go() { l=$1; s=$((28800+l)); G=397$l; [ $l = 1 ] && G=3999; x="--socks5-hostname 127.0.0.1:$s"
 $V $G 1000 3003,3005,$G -c "exec $D/u/uqb socks -c $D/u/config.json -b 127.0.0.1 -p $s -P 4443 --http2 -s $H" > uq.$l 2>&1 < /dev/null &
 t=""; i=0; while [ $i -lt 7 ] && [ -z "$t" ]; do sleep 0.7; t=$(curl -s $x -m 2 https://www.cloudflare.com/cdn-cgi/trace | grep colo=); i=$((i+1)); done; : > ok.$l
 n=0; while [ $(ls ok.* | wc -l) -lt 4 ] && [ $n -lt 40 ]; do sleep 0.2; n=$((n+1)); done
 d=$(curl -s $x -m 7 -o /dev/null -w '%{size_download} %{time_starttransfer} %{time_total} %{http_code}' "https://cdn.jsdelivr.net/pyodide/v0.24.1/full/pyodide.asm.wasm?$l$k")
 echo "$k|$l|${t:-НЕТ} $i|$d|сброс $(grep -c 'reset by peer' uq.$l)|$(date +%T)" >> $O; }
ex() { echo "# $(date +%T) $($V 3998 -c "curl -s -m 5 'http://ip-api.com/line/?fields=as'" </dev/null) $(dumpsys battery | grep level)" >> $O; }
ex; k=0; while [ $k -lt $2 ]; do rm -f ok.*; w=""; for l in 1 2 3 4; do go $l & w="$w $!"; done; sleep 10; for i in 1 2 3 4 5 6 7 8 9 10 11 12; do [ $(grep -c "^$k|" $O) = 4 ] && break; sleep 0.5; done; kl 288; sleep 0.7; k=$((k+1)); done; ex; echo "# КОНЕЦ" >> $O
