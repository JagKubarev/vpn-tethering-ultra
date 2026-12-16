#!/system/bin/sh
# сырой HTTP-запрос: rq.sh адрес пауза кусок... — каждый кусок (формат printf) отдельной записью через пауза с;
# вывод: первая строка ответа и Location, или «-» (тишина)
BB=/data/adb/ksu/bin/busybox
ip=$1; d=$2; shift 2
r=$( ( for p in "$@"; do printf "$p"; sleep $d; done; sleep 4 ) | timeout 9 $BB nc -w 6 $ip 80 2>/dev/null | head -c 2000 | tr -d '\r' )
[ -n "$r" ] || { echo "-"; exit; }
echo "$(echo "$r" | head -1) L=$(echo "$r" | grep -i '^location:' | head -1 | cut -d' ' -f2 | cut -d/ -f3)"
