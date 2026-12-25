#!/system/bin/sh
# Рядом с igwatch.sh: программа keep (keep/main.go) держит открытые соединения с Meta и испытывает их в волну. Через обход модуля, группа 3981.
# keep.sh секунд [ещё ключи keep]; журнал — /data/local/tmp/keep.log
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; O="-m owner --uid-owner 0 --gid-owner 3981"; T=/data/local/tmp; s=${1:-14400}; shift
trap '$I -t nat -D OUTPUT $O -j RETURN 2>/dev/null; [ -n "$P" ] && kill $P 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP; $I -t nat -I OUTPUT $O -j RETURN
$M/bin/vtgid-arm64 3981 -c "exec $T/keep -t $s -z $(($(date +%z | cut -c2-3 | sed s/^0//))) $*" >> $T/keep.log 2>&1 & P=$!
wait $P
