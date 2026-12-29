# infx.sh [СТРАНА] [ПОРТ] — WARP (MASQUE) целиком внутри Firefox VPN, без перехода на прямой путь: usque (SOCKS) -> vtfox -udp -> Cloudflare. Модуль не трогает.
C=${1:-DE}; P=${2:-443}; M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64; W=/data/local/tmp/un/infx; S=127.0.0.1:19403
CA=/data/local/tmp/vpn_tether_op_ca.pem; mkdir -p $W; cd $W || exit 1; rm -f *.log
UQ=$(ls $M/bin/usque-arm64 $M/bin/usque 2>/dev/null | head -1); FX=$(ls $M/bin/vtfox-arm64 $M/bin/vtfox 2>/dev/null | head -1)
cp $UQ $W/usque; chmod 755 $W/usque; UQ=$W/usque   # uid 1000 в /data/adb не пускают
sed 's/"endpoint_v4": *"[^"]*"/"endpoint_v4": "127.0.0.1"/' /data/local/tmp/vt_usque/config.json > c.json; chown -R 1000:1000 $W; chmod 600 c.json
fin() { for p in $(ps -A -o PID,ARGS | grep -E "[v]tfox.*127.0.0.1:19402 |[u]sque.*-p 19403 " | awk '{print $1}'); do kill $p; done; rm -f c.json; }
trap fin EXIT; trap 'exit 1' INT TERM HUP
cu() { curl -s -k -x socks5h://$S "$@" </dev/null; }
setsid $VG 3991 -c "SSL_CERT_FILE=$CA exec $FX run -root /data/adb/vpn_tether_fx -socks 127.0.0.1:19402 -country $C -tz $(date +%z) -udp 127.0.0.1:19401=162.159.198.2:$P" </dev/null >fox.log 2>&1 &
i=0; while [ $i -lt 15 ]; do grep -q SERVER fox.log && break; sleep 1; i=$((i+1)); done; echo "$(date +%T) $C:$P Firefox за $i с"
setsid $VG 3999 1000 3003,3999 -c "exec $UQ socks -c $W/c.json -b 127.0.0.1 -p 19403 -P 19401 -s apteka.ru" </dev/null >uq.log 2>&1 &
i=0; while [ $i -lt 12 ]; do sleep 1; i=$((i+1)); t=$(cu -m 4 https://1.1.1.1/cdn-cgi/trace | awk -F= '/^(colo|loc|warp)=/{printf "%s=%s ",$1,$2}'); [ -n "$t" ] && break; done
echo "WARP за $i с: ${t:-НЕ ПОДНЯЛСЯ}"; [ -n "$t" ] || { tail -4 fox.log uq.log | sed -E 's/([0-9]+\.){3}[0-9]+/IP/g'; exit; }
ok=0; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do cu -m 4 -o /dev/null -w '%{http_code} %{time_pretransfer} %{time_starttransfer}\n' https://1.1.1.1/cdn-cgi/trace; sleep 1; done | awk '$1==200{ok++; d=($3-$2)*1000; if(!m||d<m)m=d} END{printf "проба раз в секунду: %d из %d, отклик от %d мс\n",ok,NR,m}'
for u in https://discord.com/ https://www.google.com/generate_204 https://rutracker.org/forum/index.php https://claude.ai/; do echo "$u $(cu -m 7 -o /dev/null -w '%{http_code} %{time_total}' $u)"; done
for i in 1 2 3; do cu -m 7 -o /dev/null -w '%{size_download} %{time_total} %{time_starttransfer}\n' "https://speed.cloudflare.com/__down?bytes=10000000" | awk '{printf "закачка %.1f МБ, %.1f Мбит/с\n",$1/1e6,$1*8/($2-$3)/1e6}'; done
cu -m 4 https://1.1.1.1/cdn-cgi/trace | awk -F= '/^(colo|loc)=/{printf "в конце: %s ",$2}'; echo "| сбоев в журнале usque: $(grep -ciE 'reconnect|lost|error|fail' uq.log)"
