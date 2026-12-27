M=/data/adb/modules/vpn-to-hotspot-usb; C=/data/adb/vpn_tether.conf; B=/data/adb/vtbk-ct/vpn_tether.conf; L=/data/local/tmp/vpn_tether.log
ap() { for p in $(pgrep -f "$M/service.sh"); do [ "$(awk '/^PPid/{print $2}' /proc/$p/status)" = 1 ] && { touch $M/reload_req; kill -USR1 $p; return; }; done; }
cmp $C $B || exit 1
fin() { cat $B > $C; ap; rm -f /data/local/tmp/hold.sh; }
trap fin EXIT; trap 'exit 1' INT TERM HUP
T() { $M/bin/vtgid-arm64 3991 -c "curl -s -k -m 6 $1 https://1.1.1.1/cdn-cgi/trace" | sed -n "s/^$2=//p"; }
echo "адрес сети $(T '' ip)"; n0=$(wc -l < $L); echo 'WARP_COUNTRY="DE"' >> $C; ap; sleep 25
for i in 1 2 3 4 5 6; do echo "$(date +%T) loc=$(T '--interface warp0' loc) relay=$(pgrep -f 'vpn_tether_mq/vtfox relay' | tr '\n' ' ') $(grep '^warp_chain=' $M/status)"; [ $i = 6 ] || sleep 50; done
tail -n +$((n0+1)) $L | grep -E "страна|MASQUE|свой сервер" | cut -c1-170; echo "адрес сети $(T '' ip)"
