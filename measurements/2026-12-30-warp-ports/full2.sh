cd /data/local/tmp/un/wp; V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; P=/data/data/com.termux/files/usr/bin/python3
$V 3998 -c "$P line.py warp0 162.159.198.1 560 ap.bin 1701,4443" > g1 2>&1 &
$V 3998 -c "$P scan4.py q warp0 162.159.198.2 1-65535 120 1 ap.bin" > g2 2>&1; wait; cat g2; grep -E "^ *(1701|4443) " g1 | cut -c1-60; grep -E '^(warp|opera)=' /data/adb/modules/vpn-to-hotspot-usb/status
