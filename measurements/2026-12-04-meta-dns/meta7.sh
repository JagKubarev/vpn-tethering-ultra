W=$(grep '^wan=' /data/adb/modules/vpn-to-hotspot-usb/status | cut -d= -f2)
for ip in 77.88.55.242 104.16.124.96 57.144.248.34 57.144.244.1 157.240.241.174 31.13.72.36 157.240.205.174 157.240.205.35; do
    a=$(su -g 3994 -c "curl -s -k -o /dev/null -m 4 --interface $W -w 'tcp=%{time_connect}' https://$ip/ ; echo :\$?" 2>/dev/null | tr -d '\n')
    b=$(su -g 3999 -c "curl -s -k -o /dev/null -m 4 -w 'tcp=%{time_connect}' https://$ip/ ; echo :\$?" 2>/dev/null | tr -d '\n')
    echo "$ip  3994+WAN: $a   3999: $b"
done
