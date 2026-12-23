# Где встаёт закачка через AWG WARP: 6 подъёмов туннеля, сразу по 3 закачки (Cloudflare, OVH, Telegram)
. /data/local/tmp/tw_lib.sh; C=/system/bin/curl; down 2>/dev/null
f='%{http_code} %{remote_ip} conn=%{time_connect} tls=%{time_appconnect} ttfb=%{time_starttransfer} байт=%{size_download} КБ/с=%{speed_download} rc=%{exitcode}'
TGU=$(su 0 -g 3999 -c "$C -s -o /dev/null -m 6 -w '%{redirect_url}' https://telegram.org/dl/desktop/linux"); echo "TG файл: $TGU"
r=0; while [ $r -lt ${1:-3} ]; do for nm in $CAP $FREE; do
    if up 9 $nm 2>/dev/null; then
        n=0; for u in "https://speed.cloudflare.com/__down?bytes=20000000" https://proof.ovh.net/files/100Mb.dat "$TGU"; do n=$((n+1))
            su 0 -g 3999 -c "$C -s -o /dev/null -m 6 --interface warp9 -w '$f' '$u'" > $V/w$n 2>&1 & eval "P$n=$!"; done
        ping -I warp9 -c 40 -i 0.12 -W 1 1.1.1.1 > $V/pg 2>&1; wait $P1 $P2 $P3
        echo "$(date +%T) $nm | RTT 10/50/90% $(st $V/pg) потери $(grep -o '[0-9.]*% packet' $V/pg)"; for n in 1 2 3; do echo "    $(cat $V/w$n)"; done
    else echo "$(date +%T) $nm нет рукопожатия"; fi; down 9; done; r=$((r+1)); done
