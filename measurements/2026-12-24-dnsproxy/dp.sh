#!/system/bin/sh
# Два dnsproxy рядом с рабочим: old — из модуля, порты 5461/5463; new — /data/local/tmp/vtdp/new, 5462/5464. busybox sh dp.sh СЕКУНД
# 546[12] — аргументы рабочего; 546[34] — основной сервер https://127.0.0.1:9443 (adb reverse, принимает TCP и молчит), запасной 8.8.8.8
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/vtdp; O=$(ls $M/bin/dnsproxy-arm* | head -1); cd $T || exit 1
P=; for p in $(pidof ${O##*/}); do tr '\0' ' ' < /proc/$p/cmdline | grep -q ' -p 5354 ' && P=$p; done; [ -n "$P" ] || exit 1
A=$(tr '\0' ' ' < /proc/$P/cmdline | sed 's/^[^ ]* //; s/-l 0.0.0.0 -p 5354 //; s/ -o [^ ]*//'); GI=$(awk '/^Gid/{print $2}' /proc/$P/status); CD=$(tr '\0' '\n' < /proc/$P/environ | grep '^SSL_CERT_DIR=')
VG=$(ls $M/bin/vtgid-arm*); trap 'for p in $PS; do kill $p; done 2>/dev/null; pkill -f "p 546[1234] " 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
r() { $VG $GI -c "$CD exec $1 -l 127.0.0.1 -p $2 $3" > log.$2 2>&1 & PS="$PS $!"; }
S="--timeout=3s --insecure --http3=false -u https://127.0.0.1:9443/dns-query -f https://8.8.8.8/dns-query"
r $O 5461 "$A"; r ./new 5462 "$A"; r $O 5463 "$S"; r ./new 5464 "$S"
i=0; while [ $i -lt $1 ]; do sleep 5; i=$((i+5)); [ -f stop ] && break; for q in 5461 5462 5463 5464; do p=$(pgrep -f "p $q " | tail -n 1); echo "$i $q $(awk '/VmRSS/{print $2}' /proc/$p/status) КБ fd $(ls /proc/$p/fd | wc -l)"; done >> mem; done
