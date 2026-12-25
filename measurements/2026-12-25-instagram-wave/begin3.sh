#!/system/bin/sh
# Повторы лучших вариантов begin2.sh (по 5 соединений на вид и адрес, начало вразнобой). На каком байте фильтр решает судьбу соединения в волну: ClientHello (имя max.ru) кусками, мимо обхода; сколько подтвердил сервер (ss). begin3.sh адрес…
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; O="-m owner --uid-owner 0 --gid-owner 3973"; T=/data/local/tmp/b3.$$; mkdir $T; chmod 777 $T; CH=$M/zapret2/blobs/tls_clienthello_max_ru.bin; N=$(wc -c < $CH)
BB=$(ls /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox 2>/dev/null | head -1)
r1() { $I -t nat $1 OUTPUT $O -p tcp -j RETURN; $I -t mangle $1 VPN_ZAPRET $O -j RETURN; }
trap 'r1 -D 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP; r1 -I
cut_() { o=0; while [ $o -lt $N ]; do tail -c +$((o+1)) $CH | head -c $1; o=$((o+$1)); sleep $2; done; }   # кусок пауза
two() { head -c $1 $CH; sleep 2; tail -c +$(($1+1)) $CH; }   # разрез в одном месте
# тот же ClientHello двумя записями TLS: заголовок 16 03 01 + длина
rec() { b=$((N-5)); a=100; printf "\\026\\003\\001\\000\\$(printf %03o $a)"; tail -c +6 $CH | head -c $a; [ -n "$1" ] && sleep $1; c=$((b-a)); printf "\\026\\003\\001\\$(printf %03o $((c/256)))\\$(printf %03o $((c%256)))"; tail -c +$((6+a)) $CH; }
src() { case $1 in целиком) cat $CH;; куски_20) cut_ 20 0.15;; куски_50) cut_ 50 0.2;; куски_100) cut_ 100 0.3;; разрез_1) two 1;; разрез_300) two 300;; без_последнего_байта) two $((N-1));; две_записи) rec;; две_записи_пауза) rec 2;;
 запись_16000) printf '\026\003\001\076\200\001\000\076\174\003\003'; k=0; while [ $k -lt 30 ]; do k=$((k+1)); head -c 100 /dev/urandom; sleep 0.2; done;; байт_16_и_мусор) printf '\026'; sleep 1; head -c 200 /dev/urandom;; esac; sleep 9; }
echo "НАЧАЛО3 $(date +%T) ClientHello $N Б"; w=""; P=48200; for a in $*; do for n in 1 2 3 4 5; do for v in целиком куски_100 разрез_1 разрез_300 без_последнего_байта; do P=$((P+1)); echo "$P $a $v" >> $T/map
 ( src $v | $M/bin/vtgid-arm64 3973 -c "$BB nc -p $P -w 14 $a 443" > $T/$P.o 2>/dev/null ) & w="$w $!"; done; sleep 0.4; done; done
k=0; while [ $k -lt 13 ]; do k=$((k+1)); sleep 1; ss -tni "sport >= :48201 and sport <= :48299" 2>/dev/null | awk '/:482[0-9][0-9]/ { for (i=1;i<=NF;i++) if ($i ~ /:482[0-9][0-9]$/) { p=$i; sub(/.*:/,"",p) } } /bytes_acked|rto:/ { b=1; s=0; u=0; for (i=1;i<=NF;i++) { if ($i ~ /^bytes_acked:/) { b=$i; sub(/.*:/,"",b) } if ($i ~ /^bytes_sent:/) { s=$i; sub(/.*:/,"",s) } if ($i ~ /^unacked:/) { u=$i; sub(/.*:/,"",u) } } print p, b-1, s, u }' >> $T/ss; done
wait $w; while read -r p a v; do echo "$a $v $(wc -c < $T/$p.o)"; done < $T/map | awk '{ k=$1" "$2; n[k]++; if ($3>1000) o[k]++ } END { for (k in n) print "В", k, "ответили", o[k]+0 "/" n[k] }' | sort; echo "КОНЕЦ3 $(date +%T)"
