#!/system/bin/sh
# Скорость GitHub: напрямую (3984, обход), без обхода (3985), через WARP (интерфейс warp0). КБ/с, байт, время до первого байта
M=/data/adb/modules/vpn-to-hotspot-usb; C="$M/bin/curl -skL -o /dev/null -m 8"; W="-w '%{speed_download} %{size_download} %{time_starttransfer} %{http_code}'"; G=$M/bin/vtgid-arm64
p() { awk -v l="$1" '{printf "%-44s %6.0f КБ/с  %5.0f КБ  первый байт %.2f  %s\n",l,$1/1024,$2/1024,$3,$4}'; }
js=$($M/bin/curl -skL -m 8 https://github.com/bol-van/zapret2 | grep -oE 'https://github.githubassets.com/assets/[a-zA-Z0-9._-]+\.(js|css)' | sort -u | head -40 > /data/local/tmp/ghl; wc -l < /data/local/tmp/ghl); echo "ресурсов на странице (первые 40): $js"
b=https://github.com/bol-van/zapret2/releases/download/v1.0.9/zapret2-v1.0.9.tar.gz; r=https://codeload.github.com/bol-van/zapret2/tar.gz/refs/tags/v1.0.9
ip -o link | grep -oE 'warp[0-9]+' | sort -u | tr '\n' ' '; echo
for k in 1 2; do for u in https://github.com/bol-van/zapret2 $b; do n=$(echo $u | cut -c9-40); $G 3984 -c "$C $W $u" | p "обход $n"; $G 3985 -c "$C $W $u" | p "без $n"; $C -w '%{speed_download} %{size_download} %{time_starttransfer} %{http_code}' --interface warp0 $u | p "warp0 $n"; done; done
for a in 108 109 110 111; do h=github.githubassets.com; u=$(head -1 /data/local/tmp/ghl); for x in 215 154; do $G 3984 -c "$C $W --resolve $h:443:185.199.$a.$x $u" | p "ресурс 185.199.$a.$x"; done; done
