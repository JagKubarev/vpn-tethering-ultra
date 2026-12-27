#!/system/bin/sh
# wc.sh СЕКУНД — клиент раздачи без рута: раз в ~0,7 с новые соединения к тому, что идёт в WARP. t — TCP к Telegram, p — TCP к Proton (адрес из списка),
# u — QUIC к Telegram, i — пинг Telegram, n — account.proton.me по имени (какой адрес дал DNS), D/d — DNS к 8.8.4.4 и к телефону
cd /data/local/tmp; C=./curl-lk; : > wc.out; n=0; e=$(($(date +%s) + $1)); GW=$(ip route | sed -n 's/^\([0-9.]*\)\.0\/24 dev wlan0.*/\1/p'); GW=$(ip neigh show dev wlan0 | sed -n "s/^\($GW\.[0-9]*\) .*/\1/p" | head -n 1)
c() { v=$1; shift; t=$(date +%s.%N); r=$($C -sk -o /dev/null -m 4 -w '%{http_code} %{remote_ip}' "$@"); echo "$t $v $r" >> wc.out; }
q() { n4=$(printf %04d $2); { printf '\022\064\001\000\000\001\000\000\000\000\000\000\010vtlk%s\007example\003com\000\000\001\000\001' $n4; sleep 1; } | timeout 2 toybox nc -u $1 53 2>/dev/null | wc -c | sed "s/^/$(date +%s.%N) $3 /" >> wc.out; }
while [ $(date +%s) -lt $e ]; do n=$((n+1))
 c t http://149.154.167.51/ & c p --resolve mail.proton.me:443:185.70.42.37 https://mail.proton.me/ & c u --http3-only --resolve vtlk.example.com:443:149.154.167.91 https://vtlk.example.com/ &
 c n https://account.proton.me/ & q 8.8.4.4 $n D & q $GW $n d & { ping -c 1 -W 2 149.154.167.50 >/dev/null; echo "$(date +%s.%N) i $?" >> wc.out; } &
 sleep 0.7; done; wait; echo готово
