# 13 минут через Firefox VPN: запрос раз в 15 с и одно медленное скачивание через смену токена (живёт 10 мин)
V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; X="-x socks5h://127.0.0.1:18095"
( $V 3997 -c "curl -s $X -o /dev/null -m 780 --limit-rate 60k -w 'долгое скачивание: %{size_download} Б за %{time_total} с, код %{exitcode}\n' 'https://speed.cloudflare.com/__down?bytes=45000000'" > /data/local/tmp/vtfx/long.dl & )
e=$(( $(date +%s) + 780 )); while [ $(date +%s) -lt $e ]; do r=$($V 3997 -c "curl -s $X -o /dev/null -m 10 -w '%{http_code} %{time_total} %{exitcode}' https://www.example.com/"); echo "$(date +%T) $r"; sleep 15; done
sleep 3; cat /data/local/tmp/vtfx/long.dl; tail -n 5 /data/local/tmp/vtfx/log | cut -c1-200
