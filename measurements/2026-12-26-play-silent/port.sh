#!/system/bin/sh
# Плей: помнит ли фильтр удачный порт. Стойки gvt1 без малого окна, приём gvt1 модуля (STUN с меткой + разрез). Пара: случайный порт → то же с того же порта через ~0,5 с; рядом —
# новый случайный (контроль). Отдельно после удачи и после провала. Работает portgo. port.sh СЕК "ключи portgo" файл... ; ONLY — рег. выражение адресов
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; I="iptables -w 5"; T=/data/local/tmp/port.$$; mkdir $T; chmod 777 $T; K=$1; G=$2; shift 2; C=/data/local/tmp/vt_silcurl; cp $M/bin/curl $C; chmod 755 $C
j=0; w=""; for f in "$@"; do j=$((j+1)); ( $V 3996 -c "$C -skL -m 9 -r 0-999 -o /dev/null -w '%{http_code} %{remote_ip} %{url_effective}\n' https://redirector.gvt1.com/edgedl/android/studio/$f" > $T/u$j ) & w="$w $!"; done; wait $w
cat $T/u[0-9]* | awk '$1 == 206 && $2 !~ /^188/&& !z[$2]++' > $T/ok; [ -n "$ONLY" ] && { grep -E " ($ONLY) " $T/ok > $T/ok1; mv $T/ok1 $T/ok; }; head -n 8 $T/ok > $T/ok1; mv $T/ok1 $T/ok; echo "стоек $(grep -c . $T/ok)"
rl() { $I -t nat $1 OUTPUT -p tcp -m owner --gid-owner 3971 -j RETURN; $I -t mangle $1 VPN_ZAPRET -p tcp -m owner --gid-owner 3971 -j RETURN; $I -t mangle $1 POSTROUTING -p tcp --dport 443 -m owner --gid-owner 3971 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 297 --queue-bypass; }
A=$(tr '\0' ' ' < /proc/$(pgrep -f "nfqws2.*--qnum=200" | head -1)/cmdline); H=${A%%--filter-tcp*}; set -f
$(echo "$H" | sed "s/--qnum=200/--qnum=297/") --filter-tcp=443 --payload=tls_client_hello --lua-desync=fake:blob=vt_v6_stun:repeats=2:tcp_ts=-10000 --lua-desync=multisplit:pos=midsld > $T/nq 2>&1 & N=$!; set +f; sleep 1; kill -0 $N || { tail -n 3 $T/nq; exit 1; }; rl -I
trap 'trap "" EXIT; rl -D 2>/dev/null; kill $N 2>/dev/null; rm -rf $T $C' EXIT; trap 'exit 1' INT TERM HUP
awk '{print $2, $3}' $T/ok > $T/in; chmod 644 $T/in
$V 3971 -c "/data/local/tmp/portgo -t $K $G < $T/in"; date +%T
