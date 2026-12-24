#!/system/bin/sh
# 5 запросов с шагом 1 с одним соединением: группа 3984 — рабочая стратегия модуля, 3985 — мимо nfqws2 совсем (правило RETURN в VPN_ZAPRET)
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/vt_raw; : > $T; P=
for k in 1 2 3 4; do for g in 3984 3985; do for h in github.githubassets.com www.reddit.com www.apple.com pypi.org github.com; do u=https://$h/robots.txt; O="-o /dev/null"
 ( echo "$g $h $($M/bin/vtgid-arm64 $g -c "$M/bin/curl -sk $O $O $O $O $O -m 3 --rate 3600/h -w '%{http_code}:%{num_connects}:%{exitcode} ' $u $u $u $u $u" 2>/dev/null)" >> $T ) & P="$P $!"; done; done; sleep 1; done; wait $P; sort $T; rm -f $T
