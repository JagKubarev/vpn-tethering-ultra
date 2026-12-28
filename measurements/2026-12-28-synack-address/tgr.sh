# tgr.sh ВЫХОД(AS31205|AS31133) — адреса-триггеры: до, запрос, проба через 4 и 20 с; сработал — приёмы, модуль, срок (первый раз до 12 мин), новый адрес
cd /data/local/tmp/un; U=$PWD; M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; L=tgr.$1; : > $L; say() { echo "$(date +%T) $*" >> $L; }; I="iptables -w 5"
rules() { $I -t mangle $1 OUTPUT -p tcp --dport 443 -m owner --gid-owner 3998 -j CONNMARK --set-xmark 0x08000000/0x08000000; $I -t nat $1 OUTPUT -p tcp -m owner --gid-owner 3998 -j RETURN; }
trap 'rules -D; say КОНЕЦ' EXIT; trap 'exit 1' INT TERM HUP; rules -I
want() { k=0; F=$2; while [ $k -lt 12 ]; do e=$($V 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=as'" </dev/null); [ -z "$F" ] && case "$e" in *$1*) say "выход $e"; return 0;; esac; F=""; k=$((k+1)); sh $M/webctl.sh net-renew >/dev/null 2>&1; sleep 22; done; say "выход $1 не выпал"; exit 1; }
want $1 "$2"
: > pr; for h in 4pda.to jquery.com www.onetrust.com cdnjs.cloudflare.com 7-zip.org www.rarlab.com www.python.org github.com www.google.com ya.ru; do a=$(ping -c1 -W1 $h 2>/dev/null </dev/null | head -1 | grep -oE '\([0-9.]+\)' | head -1 | tr -d '()'); [ -n "$a" ] && echo "$h $a" >> pr; done; say "проба: $(tr '\n' ' ' < pr)"
probe() { rm -f o.*; n=0; w=""; while read -r h a; do n=$((n+1)); ( x=$($V 3998 -c "curl -s -k -o /dev/null -m 4 --resolve $h:443:$a -w '%{http_code}' https://$h/" </dev/null); [ "$x" = 000 ] && echo . > o.$n || echo 1 > o.$n ) & w="$w $!"; done < pr; wait $w; s=""; i=1; while [ $i -le $n ]; do s="$s$(cat o.$i)"; i=$((i+1)); done; echo $s; }
cnt() { echo "$1" | tr -d '.\n' | wc -c; }
long=0; while read -r nm h a k; do [ -z "$nm" ] && continue; b=$(probe); r=$($V 3998 -c "curl -s -k -o /dev/null -m 3 --resolve $h:443:$a -w '%{http_code}/%{time_connect}' https://$h/" </dev/null)
 case $k in *u*) echo hello | $V 3998 -c "nc -u -w 1 $a 6881" >/dev/null 2>&1;; esac
 sleep 3; p1=$(probe); sleep 15; p2=$(probe); say "$nm ответ $r | до $b | +4с $p1 | +20с $p2"
 if [ $(cnt $p2) -le $(( $(cnt $b) - 3 )) ] && [ $(cnt $p1) -le $(( $(cnt $b) - 3 )) ]; then t0=$(date +%s); say "СРАБОТАЛ $nm"
  { head -3 pr | sed 's/^/nm /'; echo "nm discord.com cf"; echo "nm x.com cf"; echo "nm www.youtube.com 142.251.151.119"; echo "nm www.google.com 142.251.153.119"; echo "nm www.rarlab.com 51.195.68.162"; } > tg; rm -f tm.$1.$nm; sh un4.sh lw $U/tm.$1.$nm 1
  sed 's/ cf$/ 104.18.32.47/' tg > tl; sh live.sh tl $U/ml.$1.$nm; say "проба после приёмов $(probe)"
  if [ $long = 0 ]; then long=1; while [ $(( $(date +%s)-t0 )) -lt 720 ]; do sleep 12; p=$(probe); echo "$(date +%T) $p" >> $L; [ $(cnt $p) -ge $(( $(cnt $b)-1 )) ] && { say "отпустило через $(( $(date +%s)-t0 )) с"; break; }; done; fi
  want $1 новый; say "новый адрес: $(probe)"; fi; done < tgs
