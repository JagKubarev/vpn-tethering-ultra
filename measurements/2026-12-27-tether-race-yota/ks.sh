M=/data/adb/modules/vpn-to-hotspot-usb
case $1 in strict) k=KILL_SWITCH_STRICT ;; gt) k=YT_RACE_TETHER ;; esac
sh $M/webctl.sh set $k $2; sh $M/webctl.sh apply
