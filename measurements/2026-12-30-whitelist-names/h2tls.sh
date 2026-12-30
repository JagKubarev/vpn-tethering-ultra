VG=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64
q() { echo "$1 $2 $($VG 3999 1000 3999 -c "/system/bin/curl -sk -m 5 --interface rmnet_data1 -o /dev/null -w 'tcp %{time_connect} tls %{time_appconnect} код %{exitcode}' --resolve $1:$2:162.159.198.2 https://$1:$2/" </dev/null 2>&1)"; }
for r in 1 2 3; do for p in 443 1701; do for n in 2gis.ru www.libreview.io www.gosuslugi.ru www.vtb.ru www.apple.com consumer-masque.cloudflareclient.com; do q $n $p & done; wait; sleep 1; done; done | sort
echo "OVH: $($VG 3999 1000 3999 -c "/system/bin/curl -sk -m 5 --interface rmnet_data1 -o /dev/null -w 'tcp %{time_connect} tls %{time_appconnect} код %{exitcode}' https://141.95.207.211/" </dev/null 2>&1)"
