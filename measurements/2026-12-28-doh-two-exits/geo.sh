# geo.sh МЕТКА [AS для смены выхода] — geocheck модуля по кандидатам и нынешним
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; O=/data/local/tmp/dh/geo.$1
[ -n "$2" ] && { n=0; while [ $n -lt 8 ]; do sh $M/webctl.sh net-renew >/dev/null 2>&1; i=0; e=""; while [ $i -lt 20 ]; do sleep 2; e=$($V 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=as'"); case "$e" in AS*) break;; esac; i=$((i+1)); done; case "$e" in *$2*) break;; esac; n=$((n+1)); done; sleep 12; }
echo "$(date +%T) $($V 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=as'")" > $O
for u in dns.bezmezhau.com dns.webshiftvpn.ru dns.wlrus.cfd geohide.ru dns.malw.link 5u35p8m9i7.cloudflare-gateway.com dns.nullsproxy.com dns.keyoneday.ru dns.comss.one xbox-dns.ru dns.nextdns.io sync.bezmezhau.com d.webshiftvpn.ru dns.magicdns.ru doh.fuckingspeedtest.com free.pereval.top dns.geodema.love dns.dagami.ru dns.semqka.xyz cf.dns-ai.ru; do
 echo "## $u" >> $O; sh $M/webctl.sh geocheck https://$u/dns-query 2>&1 | grep -vE '^H |^R via' | cut -d'|' -f2- >> $O; done; echo КОНЕЦ >> $O
