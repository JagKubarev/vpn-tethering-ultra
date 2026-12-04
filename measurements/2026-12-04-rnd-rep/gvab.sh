#!/system/bin/sh
# 04.12: A/B видеопрофиля на стойках googlevideo — свой кластер (report_mapping) rr1..rr4 + стойки из прошлых замеров
M=/data/adb/modules/vpn-to-hotspot-usb
W=$(grep '^wan=' $M/status | cut -d= -f2)
gv=$(curl -s -m 4 --interface "$W" "http://redirector.googlevideo.com/report_mapping?di=no" | sed -n 's/.*=> *\([a-z0-9-][a-z0-9-]*\).*/\1/p' | head -n 1)
sn=$(echo "$gv" | tr 'uzpkfa50vqlgb61wrmhc72xsnid83ytoje94' '0123456789abcdefghijklmnopqrstuvwxyz')
L=""; [ -n "$sn" ] && for i in 1 2 3 4; do L="$L rr$i---sn-$sn.googlevideo.com"; done
L="$L rr1---sn-5go7yner.googlevideo.com rr1---sn-u14g55-jq.googlevideo.com rr1---sn-ixh7rn76.googlevideo.com rr1---sn-4g5edndy.googlevideo.com"
echo "кластер: $gv -> $sn"
SITES="$L" exec /system/bin/sh /data/local/tmp/vtsim/abrep2.sh
