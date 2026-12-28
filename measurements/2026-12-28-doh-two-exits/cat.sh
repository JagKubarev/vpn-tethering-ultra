# cat.sh МЕТКА ПОВТОРОВ — каталог DoH
cd /data/local/tmp/dh; : > ips.$1; while read -r u; do ( h=${u%%/*}; a=$(ping -c1 -W1 $h 2>&1 | grep -oE '\([0-9]+\.[0-9.]+\)' | head -1 | tr -d '()'); echo "$u=$a" >> ips.$1 ) & done < cat.txt; wait
grep -E '=0\.0|=127|=$' ips.$1 | tr '\n' ' ' > bad.$1; T=$(grep -vE '=0\.0|=127|=$' ips.$1 | sort | tr '\n' ' ')
sh dhc.sh /data/local/tmp/dh/c.list /data/local/tmp/dh/c.$1 $2 $T
