#!/system/bin/sh
# Гонка TCP: сразу 2 или 4 соединения — два своих vtrace рядом, по одной гонке за раз, порядок в паре чередуется, одни стойки. tstep.sh СЕК файл gvt1...
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; I="iptables -w 5"; T=/data/local/tmp/tst.$$; mkdir $T; chmod 777 $T; W=$(sed -n 's/^wan=//p' $M/status); E=$1; shift; J=""
j=0; w=""; for f in "$@"; do j=$((j+1)); ( $V 3996 -c "curl -skL -m 9 -r 0-999 -o /dev/null -w '%{http_code} %{remote_ip} %{url_effective}\n' https://redirector.gvt1.com/edgedl/android/studio/$f" > $T/u$j ) & w="$w $!"; done; wait $w
cat $T/u[0-9]* | awk '$1 == 206 && $2 !~ /^188/ && !z[$2]++ { print $2, $3 }' | head -n 12 > $T/in
net() { for g in 3973:5369 3974:5370; do $I -t nat $1 OUTPUT -o $W -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner ${g%:*} -j REDIRECT --to-ports ${g#*:}; done; }
trap 'trap "" EXIT; net -D 2>/dev/null; kill $J 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP
for s in 5369:2 5370:4; do $V 3993 -c "exec $M/bin/vtrace-arm64 $W ${s%:*} ${s#*:} 240 6" > $T/l${s#*:} 2>&1 & J="$J $!"; done; sleep 0.5; net -I; e=$(($(date +%s)+E)); echo "стоек $(grep -c . $T/in)"
n=0; while [ $(date +%s) -lt $e ]; do while read -r a u; do [ $(date +%s) -ge $e ] && break; h=${u#*://}; h=${h%%/*}; printf 'url = "%s"\n' "$u" > $T/k; chmod 644 $T/k; n=$((n+1)); O="3973:2 3974:4"; [ $((n%2)) = 0 ] && O="3974:4 3973:2"
 for s in $O; do o=$($V ${s%:*} -c "curl -sk --http1.1 -r 0-2000 -m 5 --resolve $h:443:$a -K $T/k -o /dev/null -w '%{http_code} %{time_appconnect} %{time_starttransfer}'"); echo "${s#*:} $a $o"; done; done < $T/in; done > $T/r
for s in 2 4; do awk -v s=$s '$1==s{n++; if($3==206)o++; else b=b" "$2":"$3"/"$4} END{printf "сразу %s: файл отдан %d из %d%s\n", s, o, n, b}' $T/r
 awk -v s=$s '$1==s && $3==206{print $4*1000}' $T/r | sort -n | awk '{v[NR]=$1; t+=$1} END{printf "   TLS: средн %d, медиана %d, 80%% %d, 90%% %d, макс %d мс\n", t/NR, v[int(NR/2)+1], v[int(NR*.8)], v[int(NR*.9)], v[NR]}'
 awk '$6>0{print $8} ' $T/l$s | sort -n | awk '{v[NR]=$1; t+=$1} END{printf "   первый ответ: средн %d, медиана %d, 80%% %d, 90%% %d, макс %d мс\n", t/NR, v[int(NR/2)+1], v[int(NR*.8)], v[int(NR*.9)], v[NR]}'
 awk '{n++; c+=$4; k[$4]++; if($6==0)z++} END{printf "   гонок %d, соединений на гонку %.2f, открыто:", n, c/n; for(i=1;i<=6;i++)printf " %d×%d", i, k[i]; printf ", все молчали %d\n", z}' $T/l$s; done; date +%T
