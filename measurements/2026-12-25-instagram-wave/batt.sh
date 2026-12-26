#!/system/bin/sh
# Во что обходится освежение портов при погашенном экране (vtswap, rest.go): без зарядки, экран погашен — блоки по 20 мин по очереди: «освежение»
# (vtswap заново, имитация «sleep») и «без» (vtswap остановлен STOP). Экран включили или зарядка — блок брошен, vtswap работает как обычно.
# Время — по часам: во сне процессора sleep стоит, блок бывает длиннее. batt.sh ЧАСОВ; журнал batt.log: блок, минут, мА·ч, мА, КБ через сеть
cd /data/local/tmp; e=$(($(date +%s)+$1*3600)); B=/sys/class/power_supply/battery; S=vpn_tether_mswap.state.sim; W=$(sed -n 's/^wan=//p' /data/adb/modules/vpn-to-hotspot-usb/status)
p() { ps -A -o PID,ARGS | awk '$2 == "vtswap-arm64" { print $1 }'; }
norm() { kill -CONT $(p) 2>/dev/null; rm -f $S; }
trap norm EXIT; trap 'exit 1' INT TERM; trap '' HUP
idle() { [ "$(getprop debug.tracing.screen_state)" != 2 ] && [ "$(cat $B/status)" = Discharging ]; }
net() { echo $((($(cat /sys/class/net/$W/statistics/rx_bytes)/1024+$(cat /sys/class/net/$W/statistics/tx_bytes)/1024))); }
k=0
while [ $(date +%s) -lt $e ]; do
 idle || { norm; sleep 20; continue; }
 [ $k = 0 ] && { sleep 330; idle || continue; }   # после гашения экрана система ещё досматривает своё
 k=$((k+1)); if [ $((k%2)) = 1 ]; then n=освежение; echo sleep > $S; kill -CONT $(p); kill $(p); else n=без; kill -STOP $(p); fi
 sleep 40; t=$(date +%s); c=$(cat $B/charge_counter); b=$(net); ok=1
 while [ $(($(date +%s)-t)) -lt 1200 ]; do sleep 10; idle || { ok=0; break; }; done
 d=$(($(date +%s)-t)); q=$(((c-$(cat $B/charge_counter))/1000)); [ $d -gt 0 ] || d=1
 echo "$(date +%T) $n $((d/60)) мин ${q} мА·ч $((q*3600/d)) мА $(($(net)-b)) КБ $([ $ok = 1 ] || echo БРОШЕН)" >> batt.log
 [ $ok = 1 ] || { norm; k=0; }
done
