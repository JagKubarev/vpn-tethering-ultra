#!/system/bin/sh
# Три nfqws2 рядом с рабочим: orig, fix (наша правка), up (4f73c047b автора), очереди 291–293. ASH_STANDALONE=1 DBG=1 busybox sh reasm3.sh КРУГОВ
# OFF=500 — другие порты: повтор на тех же в первые минуты даёт «нет-tcp» (поток ещё помнят)
Z=/data/local/tmp/rz; cd $Z || exit 1; I="iptables -w 3 -t mangle"; M=/data/adb/modules/vpn-to-hotspot-usb; O=$Z/o; rm -rf $O; mkdir $O; PS=; KR=$1
VG=$(ls $M/bin/vtgid-arm*)   # на старых телефонах — под busybox sh (ASH_STANDALONE=1): awk нет; DBG=1 — журнал nfqws2 в log.*
rul() { $I $1 POSTROUTING -p tcp --dport 443 --sport $2 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $3 --queue-bypass; }
fin() { for q in 1 2 3; do $I -D PREROUTING -p tcp --sport 443 --dport 4${q}000:4${q}999 -m connbytes --connbytes 1:15 --connbytes-mode packets --connbytes-dir reply -j NFQUEUE --queue-num 29$q --queue-bypass; done; rul -D 41000:41999 291; rul -D 42000:42999 292; rul -D 43000:43999 293; kill $PS; }; trap 'fin 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
P=$(/system/bin/ps -A -o PID,ARGS | awk '/qnum=200 / && !/awk/ {print $1; exit}'); [ -n "$P" ] || exit 1
# аргументы — из памяти процесса: /proc/…/cmdline на ядре 3.18 обрезан на 4096 Б (24.12 стенд терял профиль «все сайты»)
set -- $(sed 's/.*) //' /proc/$P/stat); eval "A=\${46} E=\${47}"; /system/bin/dd if=/proc/$P/mem bs=4096 skip=$((A/4096)) count=$((E/4096-A/4096+1)) 2>/dev/null | tail -c +$((A%4096+1)) | head -c $((E-A)) > cmd; echo "аргументы: $(wc -c < cmd) Б"
for e in orig:291 fix:292 up:293; do tr '\0' '\n' < cmd | sed "1d; s/^--qnum=200$/--qnum=${e#*:}${DBG:+\n--debug}/" | tr '\n' '\0' > args.${e%:*}; ( exec xargs -0 -n 4000 -s 130000 ./nfqws2-${e%:*} < args.${e%:*} ) > log.${e%:*} 2>&1 & done
sleep 2; PS=$(/system/bin/ps -A -o PID,ARGS | awk '/qnum=29[123] / && !/awk|xargs/ {print $1}'); echo "запущено: $(echo $PS | wc -w)"; [ "$(echo $PS | wc -w)" = 3 ] || { tail -n 3 log.*; exit 1; }
rul -I 41000:41999 291; rul -I 42000:42999 292; rul -I 43000:43999 293
for q in 1 2 3; do $I -I PREROUTING -p tcp --sport 443 --dport 4${q}000:4${q}999 -m connbytes --connbytes 1:15 --connbytes-mode packets --connbytes-dir reply -j NFQUEUE --queue-num 29$q --queue-bypass; done
one() { # имя номер
 a=$(ping -c1 -W2 $1 | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'); k=0; while [ $k -lt $N ]; do for f in "длинное+данные 1568 1544" "длинное 1568 0" "короткое+данные 664 760"; do set -- $1 $2 $f; k2=$((k2+1))
 for e in orig:41 fix:42 up:43; do echo "${e%:*} $3 $1 $($VG 3985 -c "$Z/chtail $a $1 $((${e#*:}*1000+${OFF:-0}+$2*100+k2)) $4 $5")" >> $O/$2.${e%:*} & done; sleep 0.1; done; sleep 0.5; k=$((k+1)); done; wait; }
N=${KR:-6}; n=0; for h in ${HS:-edge-mqtt.facebook.com graph.facebook.com habr.com}; do n=$((n+1)); ( k2=0; one $h $n ) & W="$W $!"; done; wait $W
cat $O/* | awk '{k=$2" "$3" "$1; n[k]++; if($4=="hello"||$4=="alert"){g[k]++;s[k]+=$5} else b[k]=b[k]" "$4} END{for(k in n)printf "%-62s ответ %d/%d  %d мс %s\n",k,g[k],n[k],(g[k]?s[k]/g[k]:0),b[k]}' | sort
for e in orig fix up; do echo "$e: сборка начата $(grep -c "starting reassemble" log.$e), сорвана $(grep -c "reassemble session failed" log.$e), закончена $(grep -c "reassemble session finished" log.$e), отказ из-за окна $(grep -c "reasm cancelled because" log.$e)"; done; grep -h "reasm cancelled because" log.up | sort | uniq -c | head -5
