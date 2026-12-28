# one.sh РЕЖИМ(mig|direct) ПОРТ_ВХОДА ПОРТ_ПРЯМОЙ ПОДДЕЛКА(0|1)
D=$1; PI=$2; PO=$3; K=$4; B=/data/local/tmp/vtpm; W=$B/w; M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64; H=162.159.198.2
U=19401; A=19402; FS=19403; S5=19404; rm -rf $W; mkdir -p $W; cd $W || exit 1
sed 's/"endpoint_v4": *"[^"]*"/"endpoint_v4": "127.0.0.1"/' /data/local/tmp/vt_usque/config.json > c.json; chown -R 1000:1000 $W; chmod 600 c.json
pd() { for p in $(pidof $1); do tr '\0' ' ' < /proc/$p/cmdline | grep -q -e "$2" && echo $p; done; }
tr1() { curl -s -k -m $1 -x socks5h://127.0.0.1:$S5 https://1.1.1.1/cdn-cgi/trace | awk -F= '/^(colo|loc)=/{printf "%s ",$2}'; }
G="3991 1000 3003,3991"; fk=""; [ $K = 1 ] && fk="-fake $B/fake.bin"
[ $D = direct ] || { $VG 3991 -c "SSL_CERT_FILE=/data/local/tmp/vpn_tether_op_ca.pem exec $B/pmfox run -root /data/adb/vpn_tether_fx -socks 127.0.0.1:$FS -country DE -udp 127.0.0.1:$A=$H:$PI" </dev/null >fox.log 2>&1 & i=0; while [ $i -lt 12 ] && ! grep -qE 'READY|ERROR' fox.log; do sleep 0.5; i=$((i+1)); done; }
$VG $G -c "exec $B/pmfox relay -udp 127.0.0.1:$U=127.0.0.1:$A -to $H:$PO $fk" </dev/null >mig.log 2>&1 &
sleep 0.5; mp=$(pd pmfox "relay "); [ $D = direct ] && { kill -USR1 $mp; sleep 0.3; }
$VG $G -c "exec $B/pmusq socks -c $W/c.json -b 127.0.0.1 -p $S5 -P $U -s apteka.ru -S" </dev/null >uq.log 2>&1 &
sleep 1; i=0; while [ $i -lt 2 ]; do t=$(tr1 4); [ -n "$t" ] && break; i=$((i+1)); done
z=""; if [ $D = direct ]; then z=$t; t="-"; elif [ -n "$t" ]; then kill -USR1 $mp; sleep 0.5; z=$(tr1 4); [ -n "$z" ] || z=$(tr1 4); fi
echo "$D вход $PI -> прямой $PO подделка=$K | до ${t:-НЕТ}| после ${z:-МОЛЧИТ}"
for p in $mp $(pd pmfox ":$FS ") $(pd pmusq "-p $S5 "); do kill $p 2>/dev/null; done
