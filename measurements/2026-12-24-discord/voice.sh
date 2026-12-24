# voice.sh — голосовые серверы Discord без звонка (запускать через vtgid 3999): список с latency.discord.media/rtc,
# по 5 раз UDP «пинг» клиента 1337cafe на порты голоса; ответ 1337f00d. Настоящий разговор этим не проверяется
BB=/data/adb/ksu/bin/busybox; T=/data/local/tmp/vtv; cd $T || exit 1
curl -s -m 8 --capath /apex/com.android.conscrypt/cacerts https://latency.discord.media/rtc | sed 's/{"region"/\n&/g' | sed -n 's/.*"region":"\([^"]*\)","ips":\[\([^]]*\)\].*/\1 \2/p' | tr -d '"' > l
for k in 1 2 3 4 5; do while read r ips; do for ip in $(echo $ips | tr ',' ' ' | cut -d' ' -f1-4); do for p in 50001 50004 19302; do ( a=$(printf '\x13\x37\xca\xfe\0\0\0\1' | $BB timeout 3 $BB nc -u -w 2 $ip $p 2>/dev/null | $BB xxd -p); [ -n "$a" ] && a=1 || a=0; echo "$r $ip $p $a" >> o ) 2>/dev/null & done; done; done < l; wait; done 2>/dev/null
$BB awk '{k=$1" "$2; n[k" "$3]+=$4; s[k]=1} END{for(k in s) print k, "50001:" n[k" 50001"]+0 "/5", "50004:" n[k" 50004"]+0 "/5", "19302:" n[k" 19302"]+0 "/5"}' o | sort
