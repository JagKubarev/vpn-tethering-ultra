# ren.sh AS ПОПЫТОК — смена адреса до нужного AS
M=/data/adb/modules/vpn-to-hotspot-usb; n=0
net() { $M/bin/vtgid-arm64 3998 -c "curl -s -m 4 'http://ip-api.com/line/?fields=as'"; }
while [ $n -lt $2 ]; do sh $M/webctl.sh net-renew >/dev/null 2>&1; e=""; i=0; while [ $i -lt 10 ]; do sleep 2; e=$(net); case "$e" in AS*) break;; esac; i=$((i+1)); done; echo "$(date +%T) $e"; case "$e" in *$1*) exit 0;; esac; n=$((n+1)); done; exit 1
