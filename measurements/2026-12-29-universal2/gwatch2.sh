# gwatch2.sh СЕКУНД — волну ловим приёмом 1 (gs0: П1 молчит, П3 нет), потом gs4 x gt2; контроль — П1. Свой стенд, модуль не трогает
cd /data/local/tmp/un || exit 1; end=$(($(date +%s)+$1)); c=0; sh fr.sh on >/dev/null; trap 'sh fr.sh off' EXIT; trap 'exit 1' INT TERM HUP
while [ $(date +%s) -lt $end ] && [ $c -lt 3 ]; do rm -f o; TM=3 GAP=0.1 sh uu.sh gs0 gt0 o 1
 b=$(grep -c "^П1 .* 000 " o); g=$(grep -c "^П3 .* 000 " o); echo "= $(date +%T) П1 молчит $b/2, П3 $g/2"
 [ "$b" = 2 ] && [ "$g" = 0 ] || { sleep 8; continue; }
 c=$((c+1)); rm -f o; TM=3 GAP=0.1 sh uu.sh gs4 gt2 o 4; cat o; done
echo "= $(date +%T) конец, прогонов $c"
