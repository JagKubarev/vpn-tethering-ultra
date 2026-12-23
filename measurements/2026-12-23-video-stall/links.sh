# Свежие ссылки на ролики (yt-dlp из Termux, не дольше 48 с) -> /data/local/tmp/vs1223/{urls,racks}. Ссылки подписаны — наружу и в репозиторий не класть
umask 022; D=/data/local/tmp/vs1223; mkdir -p $D; cd $D
cat > y.sh <<'E'
T=/data/data/com.termux/files
export PREFIX=$T/usr HOME=$T/home TMPDIR=$T/usr/tmp PATH=$T/usr/bin:$T/usr/bin/applets:$PATH LD_LIBRARY_PATH=$T/usr/lib LANG=en_US.UTF-8
exec timeout 48 $T/usr/bin/yt-dlp --ignore-config --no-cache-dir --no-warnings --ignore-errors --retries 1 --extractor-retries 1 --match-filter "duration>240" -f 137/136/135/134 --print "%(id)s %(url)s" "$1"
E
i=0; for q in "ytsearch5:лекция история средних веков" "ytsearch5:ремонт старого трактора" "ytsearch5:village walk 4k" "ytsearch5:piano recital amateur"; do i=$((i+1)); /data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64 3993 -c "sh $D/y.sh '$q'" > u$i 2> e$i & done; wait
cat u1 u2 u3 u4 | grep 'https://' > urls; : > racks
while read -r id u; do h=${u#https://}; h=${h%%/*}; a=$(ping -c1 -W1 $h 2>/dev/null | head -1 | grep -oE '\([0-9.]+\)' | head -1 | tr -d '()'); n=$(echo $a | awk -F. '{printf "%d.%d.%d.%d/28",$1,$2,$3,$4-$4%16}'); l=нет; grep -qx "$n" /data/local/tmp/vpn_tether_ytramp.list && l=список; echo "$id $h $a $l" >> racks; done < urls
awk '{print $3, $4}' racks; head -c 300 e1
