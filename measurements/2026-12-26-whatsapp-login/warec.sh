#!/system/bin/sh
# запись начала обмена с серверами Meta на WAN и в WARP, 40 минут, остаётся на телефоне
cd /data/local/tmp; M=/data/adb/modules/vpn-to-hotspot-usb; W=$(sed -n 's/^wan=//p' $M/status); P=""
F="tcp and (net 57.144.0.0/16 or net 31.13.0.0/16 or net 157.240.0.0/16) and not host 57.144.74.192 and not host 31.13.72.53"
for i in $W $(ls /sys/class/net | grep -iE "^(wg|awg|warp|vtw)"); do timeout 2400 tcpdump -ni $i -s 120 -c 60000 -w wa-$i.pcap "$F" >/dev/null 2>&1 & P="$P $!"; done; wait $P
