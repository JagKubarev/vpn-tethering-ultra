#!/system/bin/sh
# Пропускает ли фильтр настоящий пакет с завышенной длиной приветствия: ClientHello (664 Б), в заголовке длина L, мимо обхода; сколько подтвердил сервер (ss). begin4.sh адрес…
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; O="-m owner --uid-owner 0 --gid-owner 3972"; T=/data/local/tmp/b4.$$; mkdir $T; chmod 777 $T; CH=$M/zapret2/blobs/tls_clienthello_max_ru.bin; N=$(wc -c < $CH)
BB=$(ls /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox 2>/dev/null | head -1)
r1() { $I -t nat $1 OUTPUT $O -p tcp -j RETURN; $I -t mangle $1 VPN_ZAPRET $O -j RETURN; }
trap 'r1 -D 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP; r1 -I
cut_() { o=0; while [ $o -lt $N ]; do tail -c +$((o+1)) $CH | head -c $1; o=$((o+$1)); sleep $2; done; }   # кусок пауза
two() { head -c $1 $CH; sleep 2; tail -c +$(($1+1)) $CH; }   # разрез в одном месте
# тот же ClientHello двумя записями TLS: заголовок 16 03 01 + длина
rec() { b=$((N-5)); a=100; printf "\\026\\003\\001\\000\\$(printf %03o $a)"; tail -c +6 $CH | head -c $a; [ -n "$1" ] && sleep $1; c=$((b-a)); printf "\\026\\003\\001\\$(printf %03o $((c/256)))\\$(printf %03o $((c%256)))"; tail -c +$((6+a)) $CH; }
oc() { printf "\\$(printf %03o $1)"; }
lh() { printf '\026\003\001'; oc $(($1/256)); oc $(($1%256)); printf '\001\000'; oc $((($1-4)/256)); oc $((($1-4)%256)); tail -c +10 $CH; }   # длина L
src() { case $1 in целиком) cat $CH;; без_последнего_байта) head -c $((N-1)) $CH;; L*_потом_ещё) x=${1#L}; lh ${x%%_*} > $T/f.$P; cat $T/f.$P; sleep 2; head -c 300 /dev/urandom;; L*_куски) x=${1#L}; lh ${x%%_*} > $T/f.$P; head -c 100 $T/f.$P; sleep 1; tail -c +101 $T/f.$P;; L*) lh ${1#L} > $T/f.$P; cat $T/f.$P;; мусор) head -c 600 /dev/urandom;; запись_данных_1500) printf '\027\003\003\005\334'; head -c 600 /dev/urandom;; esac; sleep 8; }
echo "НАЧАЛО4 $(date +%T) ClientHello $N Б"; w=""; P=48100; for a in $*; do for v in целиком без_последнего_байта L660 L700 L900 L1200 L2000 L4000 L8000 L1200_потом_ещё L4000_куски мусор запись_данных_1500; do P=$((P+1)); echo "$P $a $v" >> $T/map
 ( src $v | $M/bin/vtgid-arm64 3972 -c "$BB nc -p $P -w 14 $a 443" > $T/$P.o 2>/dev/null ) & w="$w $!"; done; done
k=0; while [ $k -lt 9 ]; do k=$((k+1)); sleep 1; ss -tni "sport >= :48101 and sport <= :48199" 2>/dev/null | awk '/:481[0-9][0-9]/ { for (i=1;i<=NF;i++) if ($i ~ /:481[0-9][0-9]$/) { p=$i; sub(/.*:/,"",p) } } /bytes_acked|rto:/ { b=1; s=0; u=0; for (i=1;i<=NF;i++) { if ($i ~ /^bytes_acked:/) { b=$i; sub(/.*:/,"",b) } if ($i ~ /^bytes_sent:/) { s=$i; sub(/.*:/,"",s) } if ($i ~ /^unacked:/) { u=$i; sub(/.*:/,"",u) } } print p, b-1, s, u }' >> $T/ss; done
wait $w; while read -r p a v; do echo "Б $a $v подтверждено $(awk -v p=$p '$1==p && $2>m { m=$2 } END { print m+0 }' $T/ss) Б, без ответа кусков $(awk -v p=$p '$1==p { u=$4 } END { print u+0 }' $T/ss), от сервера $(wc -c < $T/$p.o) Б"; done < $T/map; echo "КОНЕЦ4 $(date +%T)"
