# modab.sh ФАЙЛ_СТРАТЕГИИ — поставить её в модуль, перезапустить, по 1 запросу к имени подряд 3 круга: сколько срывов до первого ответа
M=/data/adb/modules/vpn-to-hotspot-usb; S=$M/zapret2/strategies/vt_soft_crck_v6_long.conf; U=/data/local/tmp/un
cat $U/zapret.sh > $M/lib/zapret.sh; o=$(pidof nfqws2-arm64); sh $M/webctl.sh restart >/dev/null; k=0
while [ $k -lt 30 ]; do sleep 2; n=$(pidof nfqws2-arm64); [ -n "$n" ] && [ "$n" != "$o" ] && grep -q '^zapret=on' $M/status && break; k=$((k+1)); done; sleep 4; echo "== $1 $(date +%T)"
for r in 1 2 3; do for h in www.youtube.com youtubei.googleapis.com www.googleapis.com i.ytimg.com www.google.com play.googleapis.com rutracker.org discord.com www.hetzner.com github.com; do
 ( $M/bin/vtgid-arm64 3999 -c "curl -4 -sk -o /dev/null -m 5 -w '$r $h %{http_code} %{time_total} %{remote_ip}\n' https://$h/" </dev/null ) & done; wait; done | sort -k2,2 -k1,1
