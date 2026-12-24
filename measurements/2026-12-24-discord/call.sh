# call.sh СЕКУНД — запись звонка (в фоне, setsid): заголовки пакетов WAN + сокеты приложения раз в 0,5 с; конец — файл stop или срок
T=/data/local/tmp/vtcall; cd $T || exit 1; rm -f stop *.pcap ports act; P=com.discord
U=$(pm list packages -U $P | grep -oE "^package:$P uid:[0-9]+" | cut -d: -f3); W=$(ip route get 8.8.8.8 uid $U | grep -oE 'dev [^ ]+' | cut -d' ' -f2); echo "uid $U dev $W $(date +%T)" > act
tcpdump -i $W -s 220 -w a.pcap 'udp or tcp port 443 or tcp port 8443 or tcp portrange 2052-2096' 2>tcp.err & TP=$!
trap 'kill $TP; echo "конец $(date +%T)" >> act; rm -f stop' EXIT; trap 'exit 1' INT TERM HUP
E=$(( $(date +%s) + $1 )); while [ ! -f stop ] && [ $(date +%s) -lt $E ]; do ss -tuanp 2>/dev/null | grep "\"$P\"" | sed 's/::ffff://g; s/[][]//g' | tr -s ' ' | cut -d' ' -f1,5,6 | sed "s/^/$(date +%s) /"; sleep 0.5; done > ports
