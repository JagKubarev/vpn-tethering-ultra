#!/system/bin/sh
# Сторож Meta + две пробы в волну. В покое раз в ~5 с соединение к одному из трёх адресов со своего порта (20000+), закрывает через раз сбросом (ss -K) и как обычно, помнит порт.
# Волна — молчат два адреса, а Google отвечает. Тогда: win-wave.sh (малое окно один раз и дважды) и каждые ~8 с по каждому адресу разом: «новое» — свежий порт;
# «старый» — порт, живший до волны 10 с … 10 мин назад; «ещё_раз» — порт, уже сработавший в эту волну; «чужой» — порт, живший с другим адресом Meta.
# (26.12 keep.log: порт только что закрытого живого — 8 из 8 в двух длинных волнах, просто новое — 0 из 10; в коротких — 0 из 12.)
# ports.sh СЕКУНД [сим — считать волной 25 с, проверка стенда]. Журнал — /data/local/tmp/ports.log
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; I="iptables -w 5"; D=/data/local/tmp; L=$D/ports.log; T=$D/ports.d; H=scontent-hel3-1.cdninstagram.com
AS="57.144.74.192 31.13.72.53 157.240.205.63"; R="OUTPUT -p tcp -m owner --uid-owner 0 --gid-owner 3981 -j RETURN"; sim=$2
say() { echo "$(date +%T) $*" >> $L; }
nat() { $I -t nat -C $R 2>/dev/null || $I -t nat -I $R; }
rm -rf $T; mkdir $T; : > $T/pool; trap 'trap "" EXIT; $I -t nat -D $R 2>/dev/null; rm -rf $T; say СТОП' EXIT; trap 'exit 1' INT TERM HUP; nat
P=$((20000 + $(date +%s) % 9000)); np() { P=$((P+1)); [ $P -gt 29990 ] && P=20000; }
# адрес порт [сброс] → код ответа; занятый порт — «занят»
go() { if [ "$3" = сброс ]; then $V 3981 -c "curl -sk -o /dev/null --local-port $2 --limit-rate 300 -m 3 --resolve $H:443:$1 -w '%{http_code} %{exitcode}' https://$H/favicon.ico" > $T/o$2 & sleep 1.3; ss -K -tn dst $1 dport = :443 sport = :$2 >/dev/null 2>&1; wait $!
 else $V 3981 -c "curl -sk -o /dev/null --local-port $2 -m 4 --resolve $H:443:$1 -w '%{http_code} %{exitcode}' https://$H/favicon.ico" > $T/o$2; fi
 read -r x y < $T/o$2; rm -f $T/o$2; case "$x $y" in "000 45") echo занят;; 000*|"") echo нет;; *) echo да;; esac; }
google() { x=$($V 3981 -c "curl -sk -o /dev/null -m 4 --resolve www.google.com:443:142.251.150.4 -w '%{http_code}' https://www.google.com/favicon.ico"); [ "$x" != 000 ]; }
# вид адрес порт когда_закрыт чем
one() { a=0; [ $4 -gt 0 ] && a=$(($(date +%s)-$4)); [ $4 -gt 0 ] && ss -K -tn dst $2 dport = :443 sport = :$3 >/dev/null 2>&1; z=$(go $2 $3 сброс); echo "$1 $2 $3 $a $5 $z" >> $T/r; [ $z = да ] && case $1 in старый|ещё_раз) echo "$2 $3 $(date +%s) сброс" >> $T/again;; esac; }
# порт адреса $1 возрастом ближе всего к $2 с — вынуть из запаса
take() { q=$(awk -v a=$1 -v g=$2 -v n=$(date +%s) '$1==a{d=n-$3-g; if(d<0)d=-d; if(b==""||d<m){m=d;b=$0}} END{if(b!=""&&m<=g/2+8)print b}' $T/pool); [ -n "$q" ] && { grep -vxF "$q" $T/pool > $T/p2; mv $T/p2 $T/pool; }; [ -n "$q" ]; }
wave() { t0=$(date +%s); : > $T/r; : > $T/again; good=0; k=0; mw=""; say "ВОЛНА НАЧАЛО, портов в запасе $(grep -c . $T/pool), модуль: $(grep '^ipwave=' $M/status)"
 sh $D/win-wave.sh >> $L 2>&1 & ww=$!
 while [ $good -lt 2 ] && [ $(($(date +%s)-t0)) -lt 1500 ]; do k=$((k+1)); nat; w=""; n0=$(grep -c . $T/r); mv $T/again $T/ag; : > $T/again
  for a in $AS; do np; one новое $a $P 0 - & w="$w $!"; for g in 10 45 100 240 500; do take $a $g && { set -- $q; one старый $1 $2 $3 $4 & w="$w $!"; }; done
   for q in $(grep "^$a " $T/ag | head -n 2 | tr ' ' ,); do set -- $(echo $q | tr , ' '); one ещё_раз $1 $2 $3 $4 & w="$w $!"; done
   if [ $k -le 4 ]; then case $a in 57*) b=31.13.72.53;; 31*) b=157.240.205.63;; *) b=57.144.74.192;; esac; take $b 30 && { set -- $q; one чужой $a $2 $3 $4 & w="$w $!"; }; fi; done; wait $w
  tail -n +$((n0+1)) $T/r | sed "s/^/$(date +%T) +$(($(date +%s)-t0)) /" >> $L
  [ -z "$mw" ] && mw=$(sed -n 's/^ipwave=//p' $M/status) && [ -n "$mw" ] && say "модуль узнал волну через $(($(date +%s)-t0)) с: $mw"
  if [ -n "$sim" ]; then [ $(($(date +%s)-t0)) -ge 25 ] && break; sleep 3; continue; fi
  if [ $(tail -n +$((n0+1)) $T/r | grep "^новое" | grep -c "да$") -ge 2 ]; then good=$((good+1)); sleep 1; else good=0; sleep 5; fi; done
 say "ВОЛНА КОНЕЦ, длилась $(($(date +%s)-t0)) с; модуль: ${mw:-не заметил}"; wait $ww
 awk '$6!="занят"{b=$1; if($1=="старый")b=b" "$5" "($4<30?"до 30 с":$4<90?"30–90 с":$4<200?"90–200 с":$4<400?"200–400 с":"дольше 400 с"); n[b]++; if($6=="да")o[b]++} $6=="занят"{z++} END{for(b in n)print "ИТОГ "b": "o[b]+0" из "n[b]; print "ИТОГ занятых портов "z+0}' $T/r | sort >> $L; }
say "СТАРТ $(date +%d.%m)"; e=$(($(date +%s)+$1)); c=0; f=0
while [ $(date +%s) -lt $e ]; do
 for a in $AS; do np; p=$P; c=$((c+1)); h=обычно; [ $(((c-1)/3%2)) = 0 ] && h=сброс; z=$(go $a $p $h)
  if [ $z = да ]; then echo "$a $p $(date +%s) $h" >> $T/pool
  else f=$((f+1)); b=31.13.72.53; [ $a = $b ] && b=57.144.74.192; np; s1=$(go $b $P); np; s2=$(go $a $P); google && s3=да || s3=нет; say "СРЫВ $a $z, другой адрес $s1, повтор $s2, Google $s3"; [ "$s1$s2$s3" = нетнетда ] && wave; fi
  [ -n "$sim" ] && [ $c -ge 12 ] && { wave; exit 0; }; [ -n "$sim" ] && sleep 1 || sleep 4; done
 nat; if [ $((c%60)) = 0 ]; then n=$(date +%s); awk -v n=$n 'n-$3<780' $T/pool > $T/p2; mv $T/p2 $T/pool; fi
 [ $((c%600)) = 0 ] && say "жив: проб $c, срывов $f"; done
