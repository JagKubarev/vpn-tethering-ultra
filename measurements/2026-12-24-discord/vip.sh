# vip.sh — тот же «пинг» по готовому списку (файл ips: «регион адрес»), 3 раза, порты: сверка сетей и пути (группа — от vtgid)
BB=$(ls /data/adb/ksu/bin/busybox /data/adb/magisk/busybox 2>/dev/null | head -n 1); cd ${0%/*} || exit 1; O=o.$$; : > $O; PS="50001 50004 50020 19302 19310"
for k in 1 2 3; do while read r ip; do for p in $PS; do ( a=$(printf '\x13\x37\xca\xfe\0\0\0\1' | $BB timeout 3 $BB nc -u -w 2 $ip $p 2>/dev/null | $BB xxd -p); [ -n "$a" ] && a=1 || a=0; echo "$r $ip $p $a" >> $O ) 2>/dev/null & done; done < ips; wait; done 2>/dev/null
$BB awk -v PS="$PS" 'BEGIN{m=split(PS,P," ")} {k=$1" "$2; n[k" "$3]+=$4; s[k]=1} END{for(k in s){l=k; for(i=1;i<=m;i++) l=l" "P[i]":"n[k" "P[i]]+0; print l}}' $O | sort
