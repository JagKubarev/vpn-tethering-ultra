# sh ovr.sh АДРЕС — второй opera-proxy на :18099 через заданный сервер: пойдёт ли трафик (модуль не трогает)
M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64; L=/data/local/tmp/vtovr${P0}.log; CA=$(tr '\0' '\n' < /proc/$(pidof opera-proxy | cut -d' ' -f1)/cmdline 2>/dev/null | grep -A1 cafile | tail -1); [ -n "$CA" ] || CA=/data/local/tmp/vpn_tether_op_ca.pem
B=$(ls $M/bin/opera-proxy* | grep -v SOURCE | head -1); AP=$(ls /data/adb/vpn_tether_op_api* 2>/dev/null | head -1); U=$(sed -n 's/^OPERA_API_URL="\{0,1\}\([^" ]*\).*/\1/p' $M/lib/opera.sh $M/service.sh | head -1)
$VG 3997 -c "exec $B -bind-address 127.0.0.1:${P0:-18099} -socks-mode -country EU -verbosity 20 -cafile $CA -api-address api2.sec-tunnel.com -override-proxy-address $1:443 -api-proxy-parallel 24 -api-proxy-list-url $U ${AP:+-api-proxy-file $AP}" > $L 2>&1 & P=$!
n=0; while [ $n -lt 40 ] && ! netstat -ltn 2>/dev/null | grep LISTEN | grep -q ":${P0:-18099} "; do sleep 1; n=$((n+1)); done; echo "порт открыт за $n с"
c() { $VG 3997 -c "curl -s -x socks5h://127.0.0.1:${P0:-18099} -m 15 $*" 2>/dev/null; }
c -o /dev/null -w "'example %{http_code} %{time_total}\n'" https://www.example.com/; c https://www.cloudflare.com/cdn-cgi/trace | grep -E "loc=|colo="
for u in https://4pda.to/ https://discord.com/ https://chatgpt.com/ https://rutracker.org/; do c -o /dev/null -w "'$u %{http_code} %{time_total}\n'" $u; done
c -o /dev/null -w "'скорость %{speed_download} Б/с, %{size_download} Б\n'" "'https://speed.cloudflare.com/__down?bytes=20000000'"
kill $P; tail -n 3 $L | cut -c1-200; rm $L
