#!/system/bin/sh
# Стенд подмены портов в волну Meta (swap/main.go), группа 3981 через обход модуля. swap.sh секунд [ключи swap]; журнал — /data/local/tmp/swap.log
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; O="-m owner --uid-owner 0 --gid-owner 3981"; T=/data/local/tmp; s=${1:-14400}; shift; W=$(sed -n 's/^wan=//p' $M/status)
trap '[ -n "$P" ] && pkill -TERM -f "^$T/swap -t" 2>/dev/null; sleep 1; $I -t nat -D OUTPUT $O -j RETURN 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP; $I -t nat -I OUTPUT $O -j RETURN
$M/bin/vtgid-arm64 3981 -c "exec $T/swap -t $s -w $W -ct $(ls $M/bin/conntrack-arm64 $M/bin/conntrack 2>/dev/null | head -1) -z $(($(date +%z | cut -c2-3 | sed s/^0//))) $*" >> $T/swap.log 2>&1 & P=$!
wait $P
