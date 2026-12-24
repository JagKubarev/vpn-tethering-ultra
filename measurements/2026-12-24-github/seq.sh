#!/system/bin/sh
# N запросов подряд одним соединением с шагом: на каком запросе и на какой секунде жизни соединения оно глохнет. ~50 с
# шаг 0 — без пауз. Группа 3984 (через обход, мимо AdGuard). seq.sh [pcap] — ещё и запись пакетов
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/ghq; rm -rf $T; mkdir $T; chmod 777 $T
CU=$(ls $M/bin/curl* | head -1); case $(uname -m) in aarch64) VG=$M/bin/vtgid-arm64;; *) VG=$M/bin/vtgid-arm;; esac; [ -x $VG ] || VG=$(ls $M/bin/vtgid* | head -1)
IF=$(ip route get 8.8.8.8 | sed -n '1s/.* dev \([^ ]*\).*/\1/p'); date +%T
[ "$1" = pcap ] && { tcpdump -i $IF -s 96 -w $T/p.pcap 'tcp portrange 44000-44099' >/dev/null 2>&1 & TD=$!; sleep 1; }
W="-w '%{num_connects} %{time_total} %{http_code}\n'"; n=0; P=
q() { # имя url шаг(в мс) число порт
 r=; [ $3 -gt 0 ] && r="--rate $((3600000/$3))/h"; O=; U=; i=0; while [ $i -lt $4 ]; do O="$O -o /dev/null"; U="$U $2"; i=$((i+1)); done
 o=$($VG 3984 -c "$CU -sk $O -m 5 --local-port $5 $r $W $U" 2>/dev/null | awk '{if($3!="000"&&$1!="0"&&NR>1)printf "N";else printf ($3=="000"?"-":"+")}'); echo "$1 шаг $3мс: $o" >> $T/r; }
for k in 1 2; do for h in github.githubassets.com/favicons/favicon.svg www.reddit.com/robots.txt www.apple.com/robots.txt github.com/robots.txt www.google.com/robots.txt; do
 for s in "0 12" "500 12" "1000 8" "2000 6" "3000 5"; do q ${h%%/*} https://$h $s $((44000+n)) & P="$P $!"; n=$((n+1)); sleep 0.1; done; done; done
wait $P; [ -n "$TD" ] && { kill $TD; sleep 1; ls -l $T/p.pcap; }
sort $T/r
