# busybox sh run2.sh СЕКУНД — ./old (5471) и ./new (5472) к dns.google без запасных
S=$1; cd /data/local/tmp/vtpair || exit 1; VG=$(ls /data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm* | head -n 1); CD=SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts
trap 'pkill -f "p 547[12] "; while iptables -D INPUT -j VTFRZ; do :; done; iptables -F VTFRZ; iptables -X VTFRZ' EXIT; trap 'exit 1' INT TERM HUP
iptables -N VTFRZ; iptables -I INPUT -j VTFRZ
for x in "./old 5471" "./new 5472"; do set -- $x; $VG 3999 -c "$CD exec $1 -l 127.0.0.1 -p $2 --timeout=3s --refuse-any -u https://dns.google/dns-query -b 77.88.8.8:53 -b 1.1.1.1:53" > log.$2 2>&1 & done
i=0; while [ $i -lt $S ] && [ ! -f stop ]; do sleep 1; i=$((i+1)); done
