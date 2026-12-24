# страница как в браузере: 40 ресурсов через одно соединение HTTP/2
M=/data/adb/modules/vpn-to-hotspot-usb; G=$M/bin/vtgid-arm64; L=$(cat /data/local/tmp/ghl)
for k in 1 2; do for w in 3984 3985 2000 warp; do s=$(date +%s%N); c="$M/bin/curl -sk -Z --parallel-max 20 -m 12 -w '%{size_download} %{http_code}\n' $(for u in $L; do printf ' -o /dev/null %s' $u; done)"
case $w in warp) o=$(sh -c "$c --interface warp0");; 2000) cp $M/bin/curl /data/local/tmp/ghcurl; chmod 755 /data/local/tmp/ghcurl; o=$(su 2000 -c "$(echo "$c" | sed "s#$M/bin/curl#/data/local/tmp/ghcurl#")");; *) o=$($G $w -c "$c");; esac
e=$(date +%s%N); echo "$o" | awk -v w=$w -v ms=$(((e-s)/1000000)) '{n++;b+=$1;if($2==200)k++}END{printf "страница целиком %s: %d/%d файлов, %d КБ за %.1f с\n",w,k,n,b/1024,ms/1000}'; done; done; rm -f /data/local/tmp/ghcurl
