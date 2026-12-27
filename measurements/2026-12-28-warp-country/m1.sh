# m1.sh СТРАНА|direct НОМЕР [keep]
C=$1; N=$2; W=/data/local/tmp/vtmig/$C; M=/data/adb/modules/vpn-to-hotspot-usb; B=/data/local/tmp/vtmig; VG=$M/bin/vtgid-arm64
E=162.159.198.2:${PORT:-443}; U=$((19000+N*10)); A=$((U+1)); FS=$((U+2)); S5=$((U+3)); mkdir -p $W; cd $W || exit 1
CA=/data/local/tmp/vpn_tether_op_ca.pem
sed 's/"endpoint_v4": *"[^"]*"/"endpoint_v4": "127.0.0.1"/' /data/local/tmp/vt_usque/config.json > c.json; chown -R 1000:1000 $W; chmod 600 c.json
kp() { for p in $(cat pids 2>/dev/null); do kill $p 2>/dev/null; done; rm -f pids; }
tr1() { curl -s -k -m 8 -x socks5h://127.0.0.1:$S5 https://1.1.1.1/cdn-cgi/trace | awk -F= '/^(colo|loc|warp)=/{printf "%s=%s ",$1,$2}'; }
lat() { for i in 1 2 3 4 5; do curl -s -k -m 8 -o /dev/null -x socks5h://127.0.0.1:$S5 -w '%{time_starttransfer} %{time_pretransfer}\n' https://1.1.1.1/cdn-cgi/trace; done | awk '{d=($1-$2)*1000; if(!n||d<m)m=d; n++} END{printf "RTT≈%d мс",m}'; }
spd() { curl -s -k -m 12 -o /dev/null -x socks5h://127.0.0.1:$S5 -w '%{size_download} %{time_total} %{time_starttransfer}\n' "https://speed.cloudflare.com/__down?bytes=8000000" | awk '{printf "%.1f МБ, %.1f Мбит/с",$1/1e6,$1*8/($2-$3)/1e6}'; }
if [ $C != direct ]; then
  setsid $VG 3991 -c "SSL_CERT_FILE=$CA exec $B/vtfmig run -root /data/adb/vpn_tether_fx -socks 127.0.0.1:$FS -country $C -tz $(date +%z) -udp 127.0.0.1:$A=$E" </dev/null >fox.log 2>&1 &
  for i in $(seq 1 20); do grep -q SERVER fox.log && break; sleep 1; done
fi
setsid $VG 3999 1000 3003,3999 -c "exec $B/mig 127.0.0.1:$U 127.0.0.1:$A $E" </dev/null >mig.log 2>&1 &
sleep 1; mp=$(ps -A -o PID,ARGS | grep "[m]ig 127.0.0.1:$U " | awk '{print $1}' | tail -1)
[ $C = direct ] && kill -USR1 $mp && sleep 1
setsid $VG 3999 1000 3003,3999 -c "exec $B/uqmig socks -c $W/c.json -b 127.0.0.1 -p $S5 -P $U -s apteka.ru -S" </dev/null >uq.log 2>&1 &
sleep 1; for i in $(seq 1 15); do t=$(tr1); [ -n "$t" ] && break; sleep 1; done
fp=$(ps -A -o PID,ARGS | grep "[v]tfmig run.*:$FS " | awk '{print $1}'); up=$(ps -A -o PID,ARGS | grep "[u]qmig socks.*-p $S5 " | awk '{print $1}'); echo "$fp $mp $up" > pids
echo "[$C] открыт за $i: ${t:-НЕ ПОДНЯЛСЯ}"; [ -n "$t" ] || { [ "$3" = keep ] && exit; tail -4 fox.log uq.log mig.log 2>/dev/null | sed -E 's/([0-9]+\.){3}[0-9]+/IP/g'; kp; exit; }
if [ $C != direct ]; then
  echo "[$C] через Firefox: $(lat)"; kill -USR1 $mp; sleep 2
  echo "[$C] после переноса: $(tr1) $(lat)"; kill $fp; sleep 2; echo "[$C] Firefox-клиент убит: $(tr1)"
fi
echo "[$C] скорость: $(spd)"; echo "[$C] $(tail -1 mig.log)"; echo "[$C] переподключений: $(grep -ciE 'reconnect|lost|error' uq.log)"
[ "$3" = keep ] || kp
