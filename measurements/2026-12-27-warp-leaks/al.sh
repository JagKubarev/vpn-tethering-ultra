#!/system/bin/sh
# al.sh СЕКУНД "СЕК:команда …" — весь трафик раздачи в WARP (WARP_ALL_TETHER=1 на время): соединения клиента без метки WARP по conntrack раз в ~0,7 с и новые SYN/UDP клиента мимо warp*
M=/data/adb/modules/vpn-to-hotspot-usb; W=/data/local/tmp/al; mkdir -p $W; cd $W; rm -f *; old=$(sed -n 's/^WARP_ALL_TETHER=//p' /data/adb/vpn_tether.conf | tail -1); echo "было WARP_ALL_TETHER=${old:-нет}"
back() { sh $M/webctl.sh set WARP_ALL_TETHER "${old:-0}" </dev/null; sh $M/webctl.sh apply </dev/null; }
trap back EXIT
sh $M/webctl.sh set WARP_ALL_TETHER 1 </dev/null; sh $M/webctl.sh apply </dev/null; sleep 9
N=$(ip -4 addr show wlan2 | awk '/inet /{print $2; exit}'); t0=$(date +%s); e=$((t0 + $1)); a=" $2 "
while [ $(date +%s) -lt $e ]; do s=$(($(date +%s) - t0))
  for x in $a; do [ $s -ge ${x%%:*} ] && { c=$(echo "${x#*:}" | tr _ ' '); echo "$s: $c"; $c >/dev/null 2>&1; a=$(echo "$a" | sed "s|$x||"); }; done
  $M/bin/conntrack-arm64 -L -s $N 2>/dev/null | awk -v s=$s '{m=0; d=""; for(i=1;i<=NF;i++){if($i~/^mark=/)m=substr($i,6)+0; if($i~/^dst=/&&d=="")d=substr($i,5); if($i~/^dport=/&&!p[NR])p[NR]=substr($i,7)} w=int(m/536870912)%2; if(d!~/^(10|192\.168|224|239|255)\./) print s, w?"в_warp":"БЕЗ_МЕТКИ", $1, d":"p[NR]}' >> ct
  echo "$s $(ip rule | grep -c 'prohibit') $(grep -o 'warp=[a-z]*' /data/local/tmp/vpn_tether.status 2>/dev/null | head -1)" >> st; sleep 0.6; done
echo "записей: $(awk '{print $2}' ct | sort | uniq -c | tr '\n' ' ')"; grep БЕЗ ct | awk '{print $3,$4}' | sort | uniq -c | sort -rn | head -15; echo "секунды без метки: $(grep БЕЗ ct | awk '{print $1}' | sort -nu | tr '\n' ' ')"
