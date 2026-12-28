# TCP и QUIC к одному серверу по очереди, порядок в кругах меняется; $1 суффикс, $2 кругов
M=/data/adb/modules/vpn-to-hotspot-usb; PATH=$PATH:$M/bin; export PATH; T=/data/local/tmp/vtfq; V=$M/bin/vtgid-$1; R=$2; CC=$3
set -- $1 $(pidof vtfox-$1); C=$(tr '\0' '\n' </proc/$2/environ | sed -n 's/^SSL_CERT_FILE=//p')
n() { iptables -w 5 -t nat $1 OUTPUT $2 -m owner --gid-owner $3 -j RETURN; }
f() { iptables -w 5 $1 OUTPUT $2 -p tcp --dport 2499 -m owner --gid-owner 3997 -j DROP; }
clean() { for x in $(pidof vtfq); do kill $x; done; f -D; n -D "" 3997; n -D "" 3987; rm -f $T $T.*; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
chmod 755 $T; n -I 1 3997; n -I 1 3987; f -I 1
s() { $V $1 -c "SSL_CERT_FILE=$C exec $T run -root /data/adb/vpn_tether_fx -socks 127.0.0.1:$2 -country $CC" >$T.log$1 2>&1 </dev/null & }
s 3987 18087; s 3997 18089
d() { # группа порт потоков: скорость за 6 с, Мбит/с
  k=0; J=""; while [ $k -lt $3 ]; do $V $1 -c "curl -sk -m 7 -o /dev/null -x socks5h://127.0.0.1:$2 -w '%{size_download}\n' 'https://speed.cloudflare.com/__down?bytes=40000000'" >$T.b$k & J="$J $!"; k=$((k+1)); done; wait $J
  t=0; k=0; while [ $k -lt $3 ]; do read z <$T.b$k; t=$((t+${z:-0}/1000)); k=$((k+1)); done; echo $((t*8/70)); }
i=0; while [ $i -lt 30 ] && ! grep -q READY $T.log3997; do sleep 0.5; i=$((i+1)); done
r=1; while [ $r -le $R ]; do for k in 1 6; do
 if [ $((r%2)) = 1 ]; then a=$(d 3987 18087 $k); b=$(d 3997 18089 $k); else b=$(d 3997 18089 $k); a=$(d 3987 18087 $k); fi
 echo "круг $r потоков $k: TCP $a QUIC $b (сотые Мбит/с)"; done; r=$((r+1)); done
for x in 3987 3997; do echo "$x: $(grep -e SERVER -e QUIC -e WARN -e ERROR $T.log$x | cut -c1-110 | head -4)"; done
