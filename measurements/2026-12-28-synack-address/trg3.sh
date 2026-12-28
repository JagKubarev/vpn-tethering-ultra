# trg2.sh ЭТАПЫ — вызвать волну Google; сторож по 6 адресам раз в ~5 с: www.google.com открыто. Молчат ≥2 круга подряд: 4+ — волна, 1–3 — отдельные адреса
cd /data/local/tmp/un; M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; L=trg.log; U=/data/local/tmp/un; : > $L; : > trg.mon; rm -f WAVE BAD STOP wave.* bad.*; say() { echo "$(date +%T) $*" >> $L; }
IPS="142.251.152.119 142.251.151.119 142.251.153.119 172.217.112.4 172.217.115.4 142.251.156.119"
R="OUTPUT -p tcp --dport 443 -m owner --gid-owner 3998 -j CONNMARK --set-xmark 0x08000000/0x08000000"; iptables -w 5 -t mangle -I $R
N="OUTPUT -p tcp -m owner --gid-owner 3998 -j RETURN"; iptables -w 5 -t nat -I $N   # мимо AdGuard: иначе запрос уходит от него и через обход
trap 'touch STOP; iptables -w 5 -t mangle -D $R; iptables -w 5 -t nat -D $N; say КОНЕЦ' EXIT; trap 'exit 1' INT TERM HUP
mon() { pb=""; while [ ! -f STOP ]; do rm -f m.*; w=""; for a in $IPS; do ( x=$($V 3998 -c "curl -s -k -o /dev/null -m 4 --resolve www.google.com:443:$a -w '%{http_code}' https://www.google.com/generate_204" </dev/null); echo "$x" > m.$a ) & w="$w $!"; done; wait $w
 bad=""; s=""; for a in $IPS; do case $(cat m.$a) in 000) bad="$bad $a"; s="$s.";; *) s="${s}1";; esac; done; both=""; for a in $bad; do case " $pb " in *" $a "*) both="$both $a";; esac; done; pb=$bad; n=$(echo $both | wc -w); echo "$(date +%T) $s" >> trg.mon
 if [ $n -ge 4 ]; then [ -f WAVE ] || say "ВОЛНА: $n из 6"; echo $both > WAVE; else [ -f WAVE ] && say "волна кончилась ($s)"; rm -f WAVE; fi
 if [ $n -gt 0 ]; then [ -f BAD ] || say "молчат:$both"; echo $both > BAD; else rm -f BAD; fi; sleep 3; done; }
mon & MP=$!
probe() { [ -d w ] && return; i=0; while [ -f BAD ] && [ $i -lt 3 ]; do i=$((i+1)); : > tg; for a in $(cat BAD | tr ' ' '\n' | head -4); do echo "nm www.youtube.com#$a $a" >> tg; echo "nm www.google.com#$a $a" >> tg; done; echo "nm discord.com#CF cf" >> tg; [ -f WAVE ] && k=wave || k=bad; say "приёмы ($k)"; sh un2.sh lw $U/$k.$(date +%H%M%S) 1; done; }
watch() { t=$(( $(date +%s) + $1 )); while [ $(date +%s) -lt $t ]; do [ -f BAD ] && probe; sleep 2; done; }
batch() { n=0; w=""; : > ld; while read -r h a; do ( x=$($V 3998 -c "curl -s -k -o /dev/null -m 4 ${a:+--resolve $h:443:$a} -w '%{http_code}' https://$h/" </dev/null); echo $x >> ld ) & w="$w $!"; n=$((n+1)); [ $((n%16)) = 0 ] && { wait $w; w=""; [ -f WAVE ] && break; }; done < $1; [ -n "$w" ] && wait $w; say "запросов $n, ответили $(grep -vc 000 ld)"; }
sed 's/#.*//' $M/zapret/list-default.txt | tr -d ' \r' | grep -E '^[a-z0-9.-]+\.[a-z]+$' | grep -v '\.ru$' | sort -u > names; cat tg.[0-9] tg.[0-9] tg.[0-9] | sed 's/^nm //' > yt
say "$($V 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=as'")"; sleep 12
for st in $1; do say "этап $st"; case $st in yt) batch yt;; names) batch names;; gfake) rm -f trg.gf; CH=1 sh ung.sh lg $U/trg.gf 10; for z in gfake gfake2 split; do say "$z: $(grep "^$z " trg.gf | grep -vc ' 000 ') из $(grep -c "^$z " trg.gf)"; done;; esac; watch ${WT:-75}; done
touch STOP; wait $MP
