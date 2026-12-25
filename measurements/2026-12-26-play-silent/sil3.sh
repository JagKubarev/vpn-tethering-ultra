#!/system/bin/sh
# Адреса, где молчал Play (журнал): тот же запрос его путём (uid 10134: гонка) и мимо гонки (3996, малое окно); _1К — запрос ~1 КБ, как у Play. Любой код — ответ. Пакеты — sil.pcap.
# sh sil2.sh СЕК КРУГОВ
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; T=/data/local/tmp/sil.$$; mkdir $T; chmod 777 $T; S=$1; R=$2; W=$(grep '^wan=' $M/status | cut -d= -f2); C=/data/local/tmp/vt_silcurl; cp $M/bin/curl $C; chmod 755 $C
u=$($V 3996 -c "curl -sk -m 7 -o /dev/null -w '%{redirect_url}\n' https://redirector.gvt1.com/edgedl/android/studio/install/2024.2.1.11/android-studio-2024.2.1.11-windows.exe"); h=${u#*://}; h=${h%%/*}; printf 'url = "%s"\n' "$u" > $T/k; chmod 644 $T/k; [ -n "$h" ] || exit 1
L=$(cat /data/local/tmp/vpn_tether.log.prev /data/local/tmp/vpn_tether.log 2>/dev/null | grep "Play:.*без ответа" | grep -oE "([0-9]+\.){3}[0-9]+" | sort | uniq -c | sort -rn | awk '$2 !~ /^188/ {print $2}' | head -${3:-7})
PAD=$(head -c 700 /dev/zero | tr "\0" a)
tcpdump -i $W -s 100 -w /data/local/tmp/sil.pcap 'tcp port 443 and (net 74.125.0.0/16 or net 173.194.0.0/16)' >/dev/null 2>&1 & D=$!; trap 'kill $D 2>/dev/null; rm -rf $T $C' EXIT; trap 'exit 1' INT TERM HUP; sleep 0.7
r=0; while [ $r -lt $R ]; do r=$((r+1)); for m in play play_1К мимо мимо_1К; do w=""; for a in $L; do
 c="$C -s -k --http1.1 --keepalive-time 1 -m $S -r 50000000-51000000 --resolve $h:443:$a -K $T/k -o /dev/null -w '%{http_code} порт %{local_port} tls %{time_appconnect} ответ %{time_starttransfer}'"
 ( [ "$m" != "${m%_1К}" ] && c="$c -A $PAD"; if [ "${m%_1К}" = play ]; then o=$(su 10134 -c "$c" 2>/dev/null); else o=$($V 3996 -c "$c"); fi; echo "$r $m $a $o" >> $T/res ) & w="$w $!"; done; wait $w; done; done; cat $T/res; date +%T; dumpsys battery | grep level
