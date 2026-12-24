#!/system/bin/sh
# Состояние во время входа: исключён ли uid из AdGuard, соединения с начала последних N минут по потокам. sh fbstate.sh UID ЧЧ:ММ:СС
date +%T; iptables -t nat -S ADGUARD_OUTPUT 2>/dev/null | grep "uid-owner $1 " || echo "uid $1 не в исключениях AdGuard"
iptables -t nat -S ADGUARD_OUTPUT 2>/dev/null | grep -c REDIRECT
ps -A -o ARGS | grep -c '[t]cpdump -i rmnet_data1 -U -s 200'
ss -tnp 2>/dev/null | grep -E 'katana|adguard' | grep -E '57\.14|157\.240|31\.13' | awk '{print $1,$5,$6}' | cut -c1-90 | sort | uniq -c
tcpdump -nn -r /data/local/tmp/fb/f.pcap 2>/dev/null | awk -v t="$2" '$1 >= t { s=$3; d=$5; sub(/:$/,"",d); p=($0 ~ /Flags/)?"tcp":"udp"; l=0; if (match($0,/length [0-9]+/)) l=substr($0,RSTART+7,RLENGTH-7)+0
 if (d ~ /\.(443|5222)$/) {k=p" "d" "s; o[k]+=l; if ($0 ~ /Flags \[R/) r[k]=r[k]" RSTк"} else if (s ~ /\.(443|5222)$/) {k=p" "s" "d; i[k]+=l; if ($0 ~ /Flags \[R/) r[k]=r[k]" RSTс"} else next
 if (!(k in a)) a[k]=$1; z[k]=$1 } END { for (k in a) { split(k,q," "); sub(/^.*\./,"",q[3]); print substr(a[k],1,8), substr(z[k],1,8), q[1], q[2], ":" q[3], "туда", o[k]+0, "обратно", i[k]+0, substr(r[k],1,12) } }' | sort | tail -60
