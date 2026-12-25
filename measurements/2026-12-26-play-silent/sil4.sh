#!/system/bin/sh
# Большие ответы (кусок 1 МБ) с настоящих ссылок gvt1: путём Play (uid 10134, гонка) и мимо гонки (3996, малое окно), кругами. sh sil4.sh СЕК КРУГОВ файл...
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; T=/data/local/tmp/sil.$$; mkdir $T; chmod 777 $T; S=$1; R=$2; shift 2; W=$(grep '^wan=' $M/status | cut -d= -f2); C=/data/local/tmp/vt_silcurl; cp $M/bin/curl $C; chmod 755 $C; E=$(($(date +%s)+72))
j=0; w=""; for f in "$@"; do j=$((j+1)); ( $V 3996 -c "curl -skL -m 9 -r 0-999 -o /dev/null -w '%{http_code} %{remote_ip} %{url_effective}\n' https://redirector.gvt1.com/edgedl/android/studio/$f" > $T/u$j ) & w="$w $!"; done; wait $w
cat $T/u[0-9]* | awk '$1 == 206 && $2 !~ /^188/ && !z[$2]++' | head -12 > $T/ok; echo "стоек $(grep -c . $T/ok)"
tcpdump -i $W -s 100 -w /data/local/tmp/sil.pcap 'tcp port 443 and (net 74.125.0.0/16 or net 173.194.0.0/16)' >/dev/null 2>&1 & D=$!; trap 'kill $D 2>/dev/null; rm -rf $T $C' EXIT; trap 'exit 1' INT TERM HUP; sleep 0.7
r=0; while [ $r -lt $R ]; do r=$((r+1)); for m in play мимо; do [ $(date +%s) -lt $E ] || break 2; w=""; i=0; while read -r c a u; do i=$((i+1)); h=${u#*://}; h=${h%%/*}; printf 'url = "%s"\n' "$u" > $T/k$i; chmod 644 $T/k$i
 c="$C -s -k --http1.1 -m $S -r $((r*3000000))-$((r*3000000+500000)) --resolve $h:443:$a -K $T/k$i -o /dev/null -w '%{http_code} порт %{local_port} tls %{time_appconnect} ответ %{time_starttransfer} байт %{size_download}'"
 ( if [ $m = play ]; then o=$(su 10134 -c "$c" 2>/dev/null); else o=$($V 3996 -c "$c"); fi; echo "$r $m $a $o" >> $T/res ) & w="$w $!"; done < $T/ok; wait $w; done; done; cat $T/res; date +%T; dumpsys battery | grep level
