cd /data/local/tmp/un/wp; V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; P=/data/data/com.termux/files/usr/bin/python3; W=$(sed -n 's/^wan=//p' /data/adb/modules/vpn-to-hotspot-usb/status)
C=/data/adb/vpn_tether_warp; scn() { $V 3998 -c "$P scan2.py $*" 2>&1; }
K1=500,854,859,864,878,880,890,891,894,903,908,928,934,939,942,943,945,946; K2=955,968,987,988,1002,1010,1014,1018,1070,1074,1180,1387,1701,1843,2371,2408,2506,3138; K3=3476,3581,3854,4177,4198,4233,4500,5279,5956,7103,7152,7156,7281,7559,8319,8742,8854,8886
scn w $W 162.159.192.1 $K1,$K2,$K3 8 7 $C/warp.conf > a1 & scn d $W 162.159.195.1 $K1 1 10 $C/warp-2.conf > a2 & scn d $W 162.159.195.1 $K2 1 10 $C/warp-3.conf > a3 & scn d $W 188.114.97.1 $K3 1 10 $C/warp-4.conf > a4 & wait; cat a1 a2 a3 a4
