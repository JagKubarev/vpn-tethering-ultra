#!/system/bin/sh
# Сводка записи: сервер, протокол, соединений, из них молчат (клиент слал данные, ответа с данными нет), байты
tcpdump -nn -r /data/local/tmp/fb/f.pcap 2>/dev/null | awk '{ s=$3; d=$5; sub(/:$/,"",d); p=($0 ~ /Flags/)?"tcp":"udp"; l=0; if (match($0,/length [0-9]+/)) l=substr($0,RSTART+7,RLENGTH-7)+0
 if (d ~ /\.(443|5222|80)$/) {k=p" "d" "s; o[k]+=l} else if (s ~ /\.(443|5222|80)$/) {k=p" "s" "d; i[k]+=l} else next; f[k]=1; if (!t0) t0=$1; t1=$1 }
 END { for (k in f) { split(k,a," "); x=a[1]" "a[2]; n[x]++; if (o[k]>0 && i[k]<200) m[x]++; O[x]+=o[k]; I[x]+=i[k] } print "запись", substr(t0,1,8), "-", substr(t1,1,8); for (x in n) printf "%-26s потоков %3d молчат %3d туда %8d обратно %9d\n", x, n[x], m[x], O[x], I[x] }' | sort -k9,9nr | head -${1:-40}
