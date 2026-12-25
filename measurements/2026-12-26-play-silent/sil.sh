#!/system/bin/sh
# Почему стойка gvt1 молчит на запрос: через модуль (3996), прямой запрос куска к первой стойке, проверки связи (keepalive) раз в 1 с, пакеты — sil.pcap (заголовки).
# sh sil.sh СЕК файл...
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; T=/data/local/tmp/sil.$$; mkdir $T; chmod 777 $T; S=$1; shift; W=$(grep '^wan=' $M/status | cut -d= -f2)
j=0; w=""; for f in "$@"; do j=$((j+1)); ( $V 3996 -c "curl -sk -m 7 -o /dev/null -w '%{redirect_url}\n' https://redirector.gvt1.com/edgedl/android/studio/$f" > $T/u$j ) & w="$w $!"; done; wait $w
tcpdump -i $W -s 100 -w /data/local/tmp/sil.pcap 'tcp port 443 and (net 74.125.0.0/16 or net 173.194.0.0/16 or net 172.217.0.0/16 or net 209.85.128.0/17)' 2>/dev/null & D=$!; trap 'kill $D 2>/dev/null; rm -rf $T' EXIT; sleep 0.7
i=0; w=""; cat $T/u[0-9]* | while read -r u; do case "$u" in https://*) ;; *) continue ;; esac; h=${u#*://}; h=${h%%/*}; a=$(ping -c1 -W1 $h 2>/dev/null | head -1 | grep -oE '\([0-9.]+\)' | head -1 | tr -d '()'); case "$a" in 188.170.*|'') continue ;; esac
 i=$((i+1)); printf 'url = "%s"\n' "$u" > $T/k$i; chmod 644 $T/k$i
 ( o=$($V 3996 -c "$M/bin/curl -s -k --http1.1 --keepalive-time 1 -m $S -r 50000000-51000000 --resolve $h:443:$a -K $T/k$i -o /dev/null -w '%{http_code} %{local_port} tls %{time_appconnect} ответ %{time_starttransfer} байт %{size_download}'"); echo "$a $o" ) & [ $((i%5)) = 0 ] && wait; done; wait
sleep 0.5; kill $D; date +%T
