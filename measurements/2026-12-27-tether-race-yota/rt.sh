#!/system/bin/sh
# rt.sh set ГОНКА_TCP РАЗДАЧЕ | rt.sh get ВРЕМЯ — на раздающем: включить и дождаться; снять журналы гонок с этого времени
M=/data/adb/modules/vpn-to-hotspot-usb; L=/data/local/tmp/vpn_tether; C=/data/adb/vpn_tether.conf
case $1 in
was) for k in YT_RACE YT_RACE_TETHER; do v=$(sed -n "s/^$k=//p" $C | tail -n 1); echo "$k=${v:-нет}"; done; dumpsys window | grep mCurrentFocus | cut -c1-110 ;;
set) sh $M/webctl.sh set YT_RACE $2 >/dev/null; sh $M/webctl.sh set YT_RACE_TETHER $3 >/dev/null; sh $M/webctl.sh apply >/dev/null
  i=0; while [ $i -lt 15 ]; do sleep 2; i=$((i+1)); s=$(sed -n 's/^yt_race_t=//p' $M/status); [ "$3:$s" = 1:on ] && break; [ $3 = 0 ] && [ -z "$s" ] && [ $i -ge 3 ] && break; done
  iptables -w 5 -t nat -Z VPN_YT_RACE_T 2>/dev/null; echo "T $(date +%s) раздаче=$s $(grep -E '^(yt_race|yt_qrace|yt_ramp|wan)=' $M/status | tr '\n' ' ')" ;;
get) for f in ytqrace ytrace; do echo "#$f"; awk -v t=$2 '$1 >= t' ${L}_$f.log; done; echo "#log"; tail -n 80 $L.log | grep YouTube; echo "#nat"; iptables -w 5 -t nat -nvxL VPN_YT_RACE_T 2>/dev/null | awk '/DNAT/ && $1 > 0 { print $1, $4, $9 }'; cat /sys/class/power_supply/battery/capacity ;;
esac
