# ck.sh МЕТКА — всё, чем пользуется модуль, через рабочий обход на нынешнем выходе. Рабочие WARP и Firefox VPN не трогаем: свои экземпляры
cd /data/local/tmp/ck; M=/data/adb/modules/vpn-to-hotspot-usb; T=$1; O=/data/local/tmp/ck/r.$T; rm -rf $O; mkdir -p $O; chmod 777 $O; V=$M/bin/vtgid-arm64; BC=/data/local/tmp/ck/curl; cp $M/bin/curl $BC; chmod 755 $BC
CA=/data/local/tmp/vpn_tether_op_ca.pem; head -c 60000 /dev/zero | tr '\0' a > up60; head -c 6000 /dev/zero | tr '\0' a > up6; chmod 644 up60 up6
g9() { $V 3999 -c "$1"; }; g1() { $V 3991 -c "$1"; }
echo "$(date +%T) $($V 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=as'")" > $O/head
Q='dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE'; H='accept: application/dns-message'
# DoH: 5 новых соединений; одно долгое — 5 запросов через 10 с; отправка 3 раза по 6 КБ в одном соединении
dns1() { u=$1; h=${u#https://}; h=${h%%/*}; n=0; t=""; for i in 1 2 3 4 5; do x=$(g9 "curl -s -m 5 -H '$H' -o /dev/null -w '%{http_code} %{time_appconnect}' '$u?$Q'"); case "$x" in 200*) n=$((n+1));; esac; t="$t ${x#* }"; done
 a=""; for i in 1 2 3 4 5; do a="$a -o /dev/null '$u?$Q&n=$i'"; done; l=$(g9 "curl -s -m 9 --rate 6/m -H '$H' -w '%{http_code}/%{num_connects} ' $a"); a=""; for i in 1 2 3; do a="$a -o /dev/null $u"; done
 p=$(g9 "curl -s -m 8 -X POST -H 'content-type: application/dns-message' --data-binary @up6 -w '%{http_code}/%{size_upload}/%{num_connects} ' $a"); echo "$h|$n/5|$t|долгое $l|отправка $p" >> $O/dns; }
# сайты: отправка 60 КБ и долгое соединение 5 запросов через 10 с
site1() { h=$1; p=""; for i in 1 2 3; do p="$p$(g1 "curl -s -k -m 9 --http1.1 -H 'Expect:' -X POST --data-binary @up60 -o /dev/null -w '%{http_code}/%{size_upload} ' https://$h/")"; done
 a=""; for i in 1 2 3 4 5; do a="$a -o /dev/null https://$h/robots.txt?$i"; done; l=$(g1 "curl -s -k -m 9 --rate 6/m -w '%{http_code}/%{num_connects} ' $a"); echo "$h|отправка $p|долгое $l" >> $O/site; }
moz() { U='Mozilla/5.0 (Android 14; Mobile; rv:146.0) Gecko/146.0 Firefox/146.0'; for i in 1 2 3; do g1 "curl -s -L -m 10 -A '$U' -o $O/p$i.html -w '%{http_code} %{time_total} %{size_download}' 'https://accounts.firefox.com/signin'"; echo; done > $O/moz.page
 grep -hoE 'https://[a-z0-9./_-]+\.(js|css|png|svg|woff2)' $O/p?.html | sort -u | head -12 > $O/moz.urls; while read -r u; do for i in 1 2; do echo "$u $(g1 "curl -s -m 10 -A '$U' -o /dev/null -w '%{http_code} %{time_total} %{size_download}' $u")" >> $O/moz.files & done; done < $O/moz.urls; wait
 for h in api.accounts.firefox.com/__heartbeat__ oauth.accounts.firefox.com/ profile.accounts.firefox.com/ vpn.mozilla.org/ firefox.settings.services.mozilla.com/v1/ api.cloudflareclient.com/ api.devices.cloudflare.com/ ; do r=""; for i in 1 2 3 4; do r="$r $(g9 "curl -s -m 6 -o /dev/null -w '%{http_code}/%{time_total}' https://$h")"; done; echo "$h $r" >> $O/moz.api; done
 for h in api.accounts.firefox.com/v1/x vpn.mozilla.org/x api.cloudflareclient.com/x; do echo "$h отправка $(g9 "curl -s -m 8 --http1.1 -H 'Expect:' -X POST --data-binary @up6 -o /dev/null -w '%{http_code}/%{size_upload}' https://$h")" >> $O/moz.api; done; }
FB=$(sed -n 's/^DNS_FALLBACKS="\(.*\)".*/\1/p' $M/service.sh | head -1); GE=$(sed -n 's/^DNS_GEO_UPSTREAMS=//p' /data/adb/vpn_tether.conf | tr -d '"')
w=""; for u in https://dns.google/dns-query $FB $GE; do dns1 $u & w="$w $!"; sleep 0.4; done; for h in nude-moon.org rutracker.org discord.com x.com www.linkedin.com github.com www.instagram.com www.facebook.com ru.wikipedia.org www.youtube.com www.cloudflare.com www.reddit.com; do site1 $h & w="$w $!"; sleep 0.4; done; moz & w="$w $!"; wait $w; echo "$(date +%T) $(sed -n 's/^wan=//p' $M/status) конец 1" >> $O/head
