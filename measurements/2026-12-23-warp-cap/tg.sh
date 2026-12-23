# Telegram через AWG (sip_pair, каждый раз новый подъём) и через живой MASQUE (warp0): файл с 149.154.167.x, рядом пинг; короткие запросы к DC
. /data/local/tmp/tw_lib.sh; C=/system/bin/curl; U=https://td.telegram.org/linux-x64/td-setup-linux-x64-7.5.3.tar.xz
RES="--resolve td.telegram.org:443:149.154.167.220"
m() {   # имя интерфейс
    su 0 -g 3999 -c "$C -s -o /dev/null -m 6 --interface $2 $RES -w 'код=%{http_code} conn=%{time_connect} ttfb=%{time_starttransfer} байт=%{size_download} Б/с=%{speed_download}' $U" > $V/t1 2>&1 & A=$!
    ping -I $2 -c 45 -i 0.12 -W 1 1.1.1.1 > $V/pt 2>&1; wait $A
    ok=0; bad=""; for a in 149.154.167.51 149.154.167.91 149.154.166.121 149.154.167.151 149.154.175.50; do
        c=$(su 0 -g 3999 -c "$C -s -o /dev/null -m 2 --interface $2 -w '%{http_code}:%{time_connect}' http://$a/api" 2>/dev/null); case $c in 000*) bad="$bad $a($c)" ;; *) ok=$((ok+1)) ;; esac; done
    echo "$(date +%T) $1 | $(cat $V/t1) | RTT $(st $V/pt) потери $(grep -o '[0-9.]*% packet' $V/pt) | DC ответили $ok/5$bad"
}
r=0; while [ $r -lt ${1:-3} ]; do
    if up 9 sip_pair; then co=$(su 0 -g 3999 -c "$C -s -m 3 --interface warp9 https://1.1.1.1/cdn-cgi/trace" | sed -n 's/^colo=//p'); m "AWG $co" warp9; else echo "AWG нет рукопожатия"; fi; down 9
    m "MASQUE" warp0; r=$((r+1)); done
