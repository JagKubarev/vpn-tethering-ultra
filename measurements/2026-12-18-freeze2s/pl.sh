#!/system/bin/sh
# Проба 18.12: отдаёт ли кэш видео, если в TLS другое имя (Host — googlevideo). 1 КБ, через обход демона.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; D=/data/local/tmp/gzf; IP=188.170.166.77
U=$(cat $D/url); H=rr2---sn-hxb54vo-v8cs.googlevideo.com; P=${U#https://$H}
for sni in $H rr2---sn-hxb54vo-v8cs.gvt1.com www.google.com redirector.gvt1.com; do
  for hh in $H $sni; do
    r=$($M/bin/vtgid-arm64 3982 -c "$C -s -k -o /dev/null -m 8 -r 0-1023 --resolve $sni:443:$IP -H 'Host: $hh' -w '%{http_code} %{size_download} %{ssl_verify_result}' 'https://$sni$P'; echo \" rc=\$?\"")
    echo "SNI=$sni Host=$hh: $r"
  done
done
