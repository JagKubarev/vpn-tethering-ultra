# f.sh СТРАНА ПОРТ СЛОТ подделок|direct — одна попытка
C=$1; PT=$2; N=$3; K=$4; B=/data/local/tmp/vtmf; W=$B/$N; M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64
E=162.159.198.2:$PT; U=$((19000+N*10)); A=$((U+1)); FS=$((U+2)); S5=$((U+3)); rm -rf $W; mkdir -p $W; cd $W || exit 1
sed 's/"endpoint_v4": *"[^"]*"/"endpoint_v4": "127.0.0.1"/' /data/local/tmp/vt_usque/config.json > c.json; chown -R 1000:1000 $W; chmod 600 c.json
pd() { for p in $(pidof $1); do tr '\0' ' ' < /proc/$p/cmdline | grep -q -e "$2" && echo $p; done; }
tr1() { curl -s -k -m $1 -x socks5h://127.0.0.1:$S5 https://1.1.1.1/cdn-cgi/trace | awk -F= '/^(colo|loc)=/{printf "%s ",$2}'; }
G="3999 1000 3003,3999"; [ $K = direct ] && G="3991 1000 3003,3991"   # без группы 3999 — мимо подделки nfqws2: сразу видно, закрыт ли порт
d=0; [ $K = direct ] && { d=1; K=0; }
[ $d = 1 ] || { setsid $VG 3991 -c "SSL_CERT_FILE=/data/local/tmp/vpn_tether_op_ca.pem exec $B/vtfmig run -root /data/adb/vpn_tether_fx -socks 127.0.0.1:$FS -country $C -udp 127.0.0.1:$A=$E" </dev/null >fox.log 2>&1 & i=0; while [ $i -lt 12 ]; do grep -q READY fox.log && break; sleep 1; i=$((i+1)); done; }
setsid $VG $G -c "exec $B/mig 127.0.0.1:$U 127.0.0.1:$A $E $B/g.bin $K" </dev/null >mig.log 2>&1 &
sleep 0.5; mp=$(pd mig ":$U "); [ $d = 1 ] && { kill -USR1 $mp; sleep 0.3; }
setsid $VG 3999 1000 3003,3999 -c "exec $B/uqmig socks -c $W/c.json -b 127.0.0.1 -p $S5 -P $U -s apteka.ru -S" </dev/null >uq.log 2>&1 &
sleep 1; i=0; while [ $i -lt 3 ]; do t=$(tr1 4); [ -n "$t" ] && break; sleep 1; i=$((i+1)); done
z=""; if [ -n "$t" ] && [ $d = 0 ]; then kill -USR1 $mp; sleep 0.5; z=$(tr1 5); [ -n "$z" ] || z=$(tr1 5); fi
[ $d = 1 ] && z=$t
echo "$(date +%T) $C :$PT fake=$4 | до ${t:-НЕТ}| после ${z:-МОЛЧИТ} | $(grep FAKE mig.log)"
kill $mp $(pd vtfmig ":$FS ") $(pd uqmig "-p $S5 ") 2>/dev/null; rm -rf $W
