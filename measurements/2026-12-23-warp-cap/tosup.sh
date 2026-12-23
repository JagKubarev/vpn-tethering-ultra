# Полисер или очередь: поток без торможения (ICMP 1200 Б на 192.0.2.1 внутри туннеля, теряется у Cloudflare), рядом пинг. Плюс tos входящих
. /data/local/tmp/tw_lib.sh; C=/system/bin/curl; W=$(sed -n 's/^wan=//p' $M/status)
tx() { cat /sys/class/net/warp9/statistics/tx_bytes; }
fl() {   # имя, потоков
    up 9 $1 2>/dev/null || { echo "$1 нет рукопожатия"; down 9; return; }
    ping -I warp9 -c 15 -i 0.1 -W 1 1.1.1.1 > $V/f0 2>&1
    k=0; P=""; while [ $k -lt $2 ]; do ping -q -I warp9 -s 1200 -i 0.002 -w 5 192.0.2.1 >/dev/null 2>&1 & P="$P $!"; k=$((k+1)); done
    sleep 0.7; a=$(tx); t0=$(cut -d' ' -f1 /proc/uptime); ping -I warp9 -c 35 -i 0.1 -W 1 1.1.1.1 > $V/f1 2>&1; b=$(tx); t1=$(cut -d' ' -f1 /proc/uptime); wait $P
    echo "$(date +%T) $1 потоков $2 | отдаём $(awk "BEGIN{printf \"%.1f\",($b-$a)*8/($t1-$t0)/1e6}") Мбит/с | RTT 10/50/90% до $(st $V/f0), под потоком $(st $V/f1) | потери $(grep -o '[0-9.]*% packet' $V/f1)"; down 9
}
up1() {  # отдача TCP: режется ли вверх
    up 9 $1 2>/dev/null || return; r=$(head -c 6000000 /dev/zero | su 0 -g 3999 -c "$C -s -o /dev/null -m 6 --interface warp9 -T - -X POST -w '%{size_upload} %{time_total}' https://speed.cloudflare.com/__up" 2>/dev/null)
    echo "$(date +%T) $1 отдача TCP: $(echo $r | awk '{printf "%.1f Мбит/с (%d Б)",$1*8/$2/1e6,$1}')"; down 9; }
tos() { up 9 $1 2>/dev/null || return; busybox timeout 3 tcpdump -s 60 -ni $W -w $V/tos >/dev/null 2>&1 & T=$!; sleep 0.5
    su 0 -g 3999 -c "$C -s -o /dev/null -m 3 --interface warp9 'https://speed.cloudflare.com/__down?bytes=9000000'"; wait $T
    echo "$(date +%T) $1 tos/ttl входящих: $(tcpdump -v -nr $V/tos 2>/dev/null | awk '/ IP /{h=$0;next} h!="" && / > / && $1!~/^162\.159\.192\.1\./{h="";next} h!=""{$0=h;h="";for(i=1;i<NF;i++){if($i=="(tos")t=$(i+1);if($i=="ttl")l=$(i+1)}k[t" "l]++} END{for(x in k)printf "%s x%d; ",x,k[x]}')"; down 9; }
tos $CAP; tos $FREE
