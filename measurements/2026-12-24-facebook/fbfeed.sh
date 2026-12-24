#!/system/bin/sh
# Лента Facebook: сводка по серверам с ЧЧ:ММ:СС, потоки «молчит» — клиент слал данные, а ответа с данными нет. sh fbfeed.sh UID ЧЧ:ММ:СС
date +%T; ps -A -o ARGS | grep -c '[t]cpdump -i rmnet_data1 -U -s 200'; iptables -t nat -S ADGUARD_OUTPUT | grep -c "uid-owner $1 -j RETURN"
dumpsys activity activities 2>/dev/null | grep -m1 topResumedActivity | grep -oE 'com\.[a-z.]+/[A-Za-z.]+' | cut -c1-90
echo "сокеты Facebook:"; ss -tnp | grep katana | awk '{print $1,$5}' | sort | uniq -c
tcpdump -nn -r /data/local/tmp/fb/f.pcap 2>/dev/null | awk -v t="$2" '$1>=t {s=$3;d=$5;sub(/:$/,"",d);p=($0~/Flags/)?"tcp":"udp";l=0;if(match($0,/length [0-9]+/))l=substr($0,RSTART+7,RLENGTH-7)+0; if(d~/\.(443|5222)$/){k=p" "d" "s;o[k]+=l}else if(s~/\.(443|5222)$/){k=p" "s" "d;i[k]+=l}else next; f[k]=1} END{for(k in f){if(o[k]==0)continue;split(k,a," ");x=a[1]" "a[2];n[x]++;if(i[k]<200){m[x]++}O[x]+=o[k];I[x]+=i[k]} for(x in n)printf "%-27s потоков %3d молчат %3d обратно %d КБ\n",x,n[x],m[x],I[x]/1024}' | sort
