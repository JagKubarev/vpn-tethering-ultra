cd /data/local/tmp/un/wp; W=$(sed -n 's/^wan=//p' /data/adb/modules/vpn-to-hotspot-usb/status); V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64
$V 3998 -c "/data/data/com.termux/files/usr/bin/python3 reset.py $W 162.159.198.2 ap.bin 4443,8095,1701 $1" 2>&1
