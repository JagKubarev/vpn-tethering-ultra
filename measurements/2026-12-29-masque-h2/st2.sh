M=/data/adb/modules/vpn-to-hotspot-usb; cd /data/local/tmp/h2
n=1; while [ $n -le 9 ]; do e=$($M/bin/vtgid-arm64 3998 -c "curl -s -m 5 'http://ip-api.com/line/?fields=as'" </dev/null); echo "$(date +%T) $n $e"; case "$e" in *AS31133*) sleep 8; sh h5.sh /data/local/tmp/h2/o7 6; exit;; esac
sh $M/webctl.sh net-renew >/dev/null 2>&1; i=0; while [ $i -lt 10 ]; do sleep 2; $M/bin/vtgid-arm64 3998 -c "curl -s -m 3 -o /dev/null http://ip-api.com/line/?fields=as" </dev/null && break; i=$((i+1)); done; n=$((n+1)); done; echo "строгий не выпал"
