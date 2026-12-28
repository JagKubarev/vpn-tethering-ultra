M=/data/adb/modules/vpn-to-hotspot-usb; cd /data/local/tmp/h2
i=0; while pgrep -f "[h]3.sh /data" >/dev/null && [ $i -lt 90 ]; do sleep 1; i=$((i+1)); done; rm -f p.*
n=1; while [ $n -le 8 ]; do sh $M/webctl.sh net-renew >/dev/null 2>&1; e=""; i=0; while [ $i -lt 12 ]; do sleep 2; e=$($M/bin/vtgid-arm64 3998 -c "curl -s -m 5 'http://ip-api.com/line/?fields=as'" </dev/null); case "$e" in AS*) break;; esac; i=$((i+1)); done
echo "$(date +%T) $n $e"; case "$e" in *AS31133*|"") ;; *) sleep 12; sh h3.sh /data/local/tmp/h2/o4 3; exit;; esac; n=$((n+1)); done; echo "мягкий не выпал"
