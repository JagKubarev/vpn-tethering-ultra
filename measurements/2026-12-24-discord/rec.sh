# rec.sh ПАКЕТ СВАЙПОВ — перезапуск приложения, листание ленты, запись: pcap (WAN, 443/80) + порты приложения (ss каждые 0,3 с)
P=$1; N=$2; T=/data/local/tmp/vtapp; mkdir -p $T; cd $T || exit 1; rm -f *.pcap ports act
U=$(pm list packages -U $P 2>/dev/null | grep -oE "$P uid:[0-9]+" | cut -d: -f2 | head -n 1); W=$(ip route get 8.8.8.8 uid $U | grep -oE 'dev [^ ]+' | cut -d' ' -f2); echo "uid $U dev $W" > act
top() { dumpsys activity activities 2>/dev/null | grep -E -m1 'topResumedActivity|mResumedActivity' | grep -q "$P/"; }
tcpdump -i $W -s 900 -w a.pcap 'port 443 or port 80 or udp' 2>tcp.err & TP=$!
( while [ ! -f stop ]; do ss -tunp 2>/dev/null | grep "\"$(echo $P | tail -c 16)\"" | sed 's/::ffff://g; s/[][]//g' | tr -s ' ' | cut -d' ' -f1,5,6; sleep 0.3; done | sort -u > ports ) &
trap 'touch stop; kill $TP; sleep 1; rm -f stop' EXIT; trap 'exit 1' INT TERM HUP
if [ -n "$3" ]; then echo "шаги $3" >> act; sleep 1; . "$3"; else   # третий аргумент — свой сценарий вместо перезапуска и листания
sleep 1; am force-stop $P; sleep 1; echo "start $(date +%s)" >> act; monkey -p $P -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1; sleep 9
i=0; while [ $i -lt $N ]; do top || { echo "нет на экране $i" >> act; break; }; input swipe 600 1900 620 700 350; i=$((i+1)); sleep 3; done
fi
echo "свайпов $i, конец $(date +%s)" >> act; screencap -p s.png; sleep 1
