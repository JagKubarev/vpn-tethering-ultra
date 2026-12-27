#!/system/bin/sh
# lc.sh СЕКУНД АДРЕС_СТОЙКИ… — клиент раздачи без рута: раз в ~0,5 с новое соединение каждого вида, метки в /data/local/tmp/lc.out: время вид код
# T/Q — TCP и QUIC к стойкам (в гонку), M — TCP к постороннему адресу, m — QUIC к постороннему, D/d — DNS к 8.8.4.4 и к телефону, P — пинг 1.0.0.1
cd /data/local/tmp; C=./curl-lk; : > lc.out; n=0; S=$1; shift; e=$(($(date +%s) + S)); GW=$(ip route | sed -n 's/^\([0-9.]*\)\.0\/24 dev wlan0.*/\1/p'); GW=$(ip neigh show dev wlan0 | sed -n "s/^\($GW\.[0-9]*\) .*/\1/p" | head -n 1)
c() { v=$1; shift; t=$(date +%s.%N); r=$($C -sk -o /dev/null -m 4 -w '%{http_code} %{time_appconnect}' "$@"); echo "$t $v $r" >> lc.out; }
q() { n4=$(printf %04d $2); { printf '\022\064\001\000\000\001\000\000\000\000\000\000\010vtlk%s\007example\003com\000\000\001\000\001' $n4; sleep 1; } | timeout 2 toybox nc -u $1 53 2>/dev/null | wc -c | sed "s/^/$(date +%s.%N) $3 /" >> lc.out; }
while [ $(date +%s) -lt $e ]; do n=$((n+1)); a=$1; shift; set -- "$@" $a
 c T --http1.1 --resolve rr1---sn-vtlk.googlevideo.com:443:$a https://rr1---sn-vtlk.googlevideo.com/generate_204 &
 c Q --http3-only --resolve rr1---sn-vtlk.googlevideo.com:443:$a https://rr1---sn-vtlk.googlevideo.com/generate_204 &
 c M http://143.198.248.7:443/ & c m --http3-only --resolve vtlk.example.com:443:104.18.27.120 https://vtlk.example.com/ &
 q 8.8.4.4 $n D & q $GW $n d & { ping -c 1 -W 2 1.0.0.1 >/dev/null; echo "$(date +%s.%N) P $?" >> lc.out; } &
 sleep 0.5; done; wait; echo готово
