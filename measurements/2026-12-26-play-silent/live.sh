#!/system/bin/sh
# Живые установки Play с правкой в модуле, между ними — круг-два phase.sh (гонка = путь Play через модуль, одно_окно = как было). sh live.sh МАКС_СЕК "пакеты" файлы gvt1...
cd /data/local/tmp; mx=$1; apps=$2; shift 2; L=vpn_tether.log; mkdir -p plb
for app in $apps; do pm path $app >/dev/null 2>&1 && { echo "$app уже стоит — не трогаю"; continue; }
 n0=$(grep -c "Play:" $L); x=$(sh pl.sh $mx $app); d=$(grep "Play:" $L | tail -n +$((n0+1)))
 echo "$x | запросов без ответа $(echo "$d" | grep -c "без ответа"), на середине $(echo "$d" | grep -c "на середине")"; echo "$d" | cut -c1-170 | tail -4
 awk '{s+=$2; if($2>m)m=$2; if($2<20)z++} END{printf "  пик %d КБ за замер, замеров %d, тихих %d\n", m, NR, z}' plb/$app.t
 grep -qx $app plb/mine 2>/dev/null && pm uninstall $app >/dev/null 2>&1; input keyevent HOME
 ONLY='74\.125\.11[01]\.[0-9]+|173\.194\.[0-9.]+' sh phase.sh 4 14 "$@" >/dev/null 2>&1; sed 's/гонка+окно.*//; s/^/  полоса: /' phase.txt; done; echo КОНЕЦ
