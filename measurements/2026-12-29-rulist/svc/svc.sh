M=/data/adb/modules/vpn-to-hotspot-usb; U=/data/local/tmp/un; cd $U; V=$M/bin/vtgid-arm64
ex() { $V 3998 -c "curl -s -m 5 'http://ip-api.com/line/?fields=as'" </dev/null | tr '\n' ' '; }
n=1; ok=0; while [ $n -le 10 ]; do sh $M/webctl.sh net-renew >/dev/null 2>&1; e=""; i=0; while [ $i -lt 12 ]; do sleep 2; e=$(ex); case "$e" in AS*) break;; esac; i=$((i+1)); done
echo "$(date +%T) $n: $e"; case "$e" in *AS31133*) ok=1; break;; esac; n=$((n+1)); done; [ $ok = 1 ] || { echo "строгий не выпал ГОТОВО"; exit; }
sleep 14; ./gy2 dns hS dS 10 10 1; awk '$2!="-"{p=$1=="dns.google"?"/resolve?name=ya.ru":($1 ~ /^(cloudflare-dns|dns\.|doh\.)/?"/dns-query?name=ya.ru&type=A":"/");print "nm " $1 p " " $2}' dS > tgS; echo "nm dns.google/resolve?name=ya.ru 8.8.4.4" >> tgS; cat tgS
for i in 1 2; do $V 3999 -c "$U/gy2 tcp $U/go.p1 $U/m.$i 40 4 1"; echo "модуль, новый порядок, прогон $i: $(cut -d'|' -f3 m.$i | sort | uniq -c | tr '\n' ' ')"; done
cat tgS tgC > tg; echo 0 > port; rm -f oD; sh unG.sh lA $U/oD 3 "П1 П2 голый П3"; echo "$(date +%T) ГОТОВО $(ex)"; grep -E '^(warp|warp_chain|opera|dns_state)=' $M/status | tr '\n' ' '
