M=/data/adb/modules/vpn-to-hotspot-usb; L=/data/local/tmp/vpn_tether.log; cd /data/local/tmp
cat w.sh > $M/lib/warp.sh; rm w.sh; cp pntest.conf /data/adb/vpn_tether_warp/pntest.conf; chmod 600 /data/adb/vpn_tether_warp/pntest.conf; rm pntest.conf
SV=$(sed -n 's/^Endpoint *= *\([0-9.]*\):.*/\1/p' /data/adb/vpn_tether_warp/amnezia_for_awg222.conf | tr -d '\r')
rs() { for i in $(seq 1 30); do o=$(sh $M/webctl.sh restart </dev/null 2>&1 | head -1); case "$o" in OK*) break;; esac; sleep 2; done; echo "   $o"; }
tcpdump -ttttnni any "net 149.154.160.0/20 or net 91.108.0.0/16 or net 91.105.192.0/23 or host 169.150.218.65 or host $SV" > ft.any 2>/dev/null & d=$!
( for i in $(seq 1 ${1:-150}); do su 2000 -c "curl -s -m 2 -o /dev/null http://149.154.167.51/" & sleep 1; done; wait ) & g=$!
T() { echo "== $(date +%H:%M:%S) $*"; }
up() { for i in $(seq 1 60); do grep -q "$1" $L && [ "$(grep -c "$1" $L)" -gt "$k" ] && break; sleep 1; done; echo "   через $i с"; }
sh $M/webctl.sh set WARP_CHAIN pntest </dev/null >/dev/null; sh $M/webctl.sh set WARP_VIA_FX 1 </dev/null >/dev/null
T "перезапуск модуля сразу в режиме Firefox"; rs; k=0; sleep 3; up "pntest поднят"; sleep 4
T "убит vtfox"; k=$(grep -c "pntest поднят" $L); kill $(pgrep -f "[s]ocks 127.0.0.1:18082 "); up "pntest поднят"; sleep 4
T "мобильная сеть выкл/вкл"; k=$(grep -c "pntest поднят\|снова отвечает" $L); svc data disable; sleep 5; svc data enable; up "pntest поднят\|снова отвечает"; sleep 4
T "обратно на WARP и свой сервер"; k=$(grep -c "после WARP — свой" $L); sh $M/webctl.sh unset WARP_VIA_FX </dev/null >/dev/null; sh $M/webctl.sh set WARP_CHAIN amnezia_for_awg222 </dev/null >/dev/null; sh $M/webctl.sh apply </dev/null; up "после WARP — свой"
T конец; kill $d; sleep 1; echo "пакетов всего $(wc -l < ft.any), по интерфейсам:"; awk '{print $3,$4}' ft.any | sort | uniq -c | sort -rn | head -12; echo "мобильный:"; grep -E " rmnet[^ ]* " ft.any | sed "s/$SV/<мой>/g" | cut -c1-170 | head -12
rm -f /data/adb/vpn_tether_warp/pntest.conf ft.any ft.cap ft.sh ft2.sh ft3.sh dep.sh; pgrep -f "[s]ocks 127.0.0.1:18082 "; grep -E "^(WARP_CHAIN|WARP_VIA_FX|WARP_STRICT)=" /data/adb/vpn_tether.conf
grep -E "WARP|WARNING|ERROR" $L | grep -E "Firefox VPN|pntest|WARNING|ERROR|блок" | grep -v "закрыто соед" | sed "s/$SV/<мой>/g" | cut -c1-190; md5sum $M/lib/warp.sh; kill $g 2>/dev/null
