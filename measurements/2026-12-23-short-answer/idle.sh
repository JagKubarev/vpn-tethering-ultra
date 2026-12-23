# Запрос 3700 Б (между порогами 4000 и 6000 с учётом ClientHello) и 6000 Б (выше обоих, контроль). Короткий ответ, потом 12 с простоя: живо ли соединение (второй запрос по нему же — num_connects 0). Через гонку, uid 2000
I="/system/bin/iptables -w 2"; M=/data/adb/modules/vpn-to-hotspot-usb; C=/data/local/tmp/vtidcurl; B=/data/local/tmp/vtidbody; L=/data/local/tmp/vpn_tether.log
cp $M/bin/curl $C; chmod 755 $C; for z in 3700 6000; do head -c $z /dev/zero | tr '\0' a > $B$z; chmod 644 $B$z; done
clean() { trap '' INT TERM HUP; $I -t nat -D OUTPUT -p tcp --dport 443 -m owner --uid-owner 2000 -j VTID 2>/dev/null; $I -t nat -F VTID; $I -t nat -X VTID; rm -f /data/local/tmp/vtidcurl /data/local/tmp/vtidbody3700 /data/local/tmp/vtidbody6000; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
R=$(awk -v t=$(($(date +%s) - 7200)) '$1 > t && $6 > 0 { print $2 }' /data/local/tmp/vpn_tether_ytrace.log | sort | uniq -c | sort -rn | awk '{ print $2 }' | awk -F. '!s[$1 $2 $3]++' | head -6)
$I -t nat -N VTID || exit 1; for a in $R; do $I -t nat -A VTID -d $a -p tcp -j REDIRECT --to-ports 5358; done
$I -t nat -I OUTPUT 1 -p tcp --dport 443 -m owner --uid-owner 2000 -j VTID
n0=$(wc -l < $L); p=""; for a in $R; do for z in 3700 6000; do su 2000 -c "$C -s -k --http1.1 -m 40 --rate 5/m --data-binary @$B$z -o /dev/null -w '$z $a %{http_code} новых %{num_connects} %{time_total}\n' --connect-to ::$a:443 'https://rr1---sn-q4fl6n66.googlevideo.com/videoplayback?[1-2]' 2>&1" & p="$p $!"; done; done
sleep 6; for a in $R; do $M/bin/conntrack-arm64 -L -p tcp --dport 443 -d $a 2>/dev/null | grep ESTABLISHED | grep "mark=2852" | sed -E 's/.*dst=([0-9.]+) sport.*packets=([0-9]+) bytes=([0-9]+) src=.*packets=[0-9]+ bytes=([0-9]+).*/\1 от клиента \3 Б за \2 пак., от сервера \4 Б/' ; done | awk '{ print $0, "полезного", $4 - 64 * $7 }'
wait $p; echo "--- журнал"; tail -n +$((n0 + 1)) $L | grep YouTube
