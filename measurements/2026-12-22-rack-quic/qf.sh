#!/system/bin/sh
# 22.12 — подделки QUIC к стойкам малого окна. Варианты разом: у каждого свой nfqws2, очередь (241+) и группа (3940+i; порт источника curl для QUIC не держит).
# Запуск: VARS="…" N=кругов OUT=имя sh qf.sh. Поля Q: круг вариант стойка код рукопожатие порт rc
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/qf1222; mkdir -p $D; O=$D/${OUT:-q}.txt; : > $O
W=$(grep '^wan=' $M/status | cut -d= -f2); VG=$M/bin/vtgid-arm64; C=$M/bin/curl; N=${N:-1}; H=${H:-r4---sn-4g5edndz.googlevideo.com}
RACKS=${RACKS:-"74.125.99.100 74.125.110.134 173.194.160.129 74.125.104.231 173.194.151.69 173.194.164.210 74.125.108.101 74.125.110.166 74.125.111.117 74.125.154.197 74.125.13.132 173.194.10.40"}
ps -A -o ARGS | grep -q '[z]apret/scan.sh' && { echo "идёт подбор/сторож модуля"; exit 1; }
RACKS=$(echo $RACKS | tr , " "); HF=$(echo $RACKS | sed "s/ / or host /g; s/^/host /"); NPS=""; G="-p udp --dport 443 -m owner --uid-owner 0 --gid-owner 3941-3952"
clean() { trap '' INT TERM HUP; for p in $NPS; do kill $p 2>/dev/null; done
  for r in $RACKS; do iptables -w 2 -D OUTPUT -d $r -p udp --dport 443 -j ACCEPT 2>/dev/null; done; iptables -w 2 -t mangle -D OUTPUT $G -j CONNMARK --set-xmark 0x08000000/0x08000000 2>/dev/null
  j=1; while [ $j -le 12 ]; do iptables -w 2 -t mangle -D POSTROUTING -o $W -p udp --dport 443 -m owner --uid-owner 0 --gid-owner $((3940 + j)) -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $((240 + j)) --queue-bypass 2>/dev/null; j=$((j + 1)); done; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
FULL=$( ( ZAPRET2_DIR="$M/zapret2"; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 QQQ ) ); HEAD=${FULL%%--filter-tcp*}
B=$M/zapret2/blobs; P="--blob=qg:@$B/quic_initial_www_google_com.bin --blob=qy:@$B/quic_initial_ya_ru.bin --blob=qx:@$B/quic_initial_5ka_ru.bin --blob=qr:@$B/quic_initial_rutube_ru.bin --filter-udp=443 --filter-l7=quic --payload=quic_initial"
va() { case $1 in
  base) echo "--lua-desync=fake:blob=qg:ip_autottl=-2,3-20:repeats=8" ;;                      # как в модуле
  g*_t*) x=${1#g}; echo "--lua-desync=fake:blob=qg:ip_ttl=${x#*_t}:repeats=${x%_t*}" ;;        # gКОЛИЧЕСТВО_tTTL
  y*_t*) x=${1#y}; echo "--lua-desync=fake:blob=qy:ip_ttl=${x#*_t}:repeats=${x%_t*}" ;;
  z*_t*) x=${1#z}; echo "--lua-desync=fake:blob=0x00000000:ip_ttl=${x#*_t}:repeats=${x%_t*}" ;;  # пустышка, не похожая на QUIC
  s*) echo "--lua-desync=fake:blob=qg:badsum:repeats=${1#s}" ;;                                # долетает, но сервер выбросит
  k*_*) x=${1#k}; echo "--lua-desync=fake:blob=qx:ip_ttl=9:repeats=${x%_*}" ;;                       # чужое имя (ya.ru → qx)
  r*_t*) echo "--lua-desync=fake:blob=qg:ip_ttl=${1#*_t}:repeats=3" ;;                       # rПОРТОВ_tTTL: гонка qrace.py
  raw) echo "--lua-desync=pass" ;;
  n*) echo "--lua-desync=fake:blob=qg:repeats=${1#n}" ;;                                       # без ограничения дальности
  esac; }
for r in $RACKS; do iptables -w 2 -I OUTPUT 1 -d $r -p udp --dport 443 -j ACCEPT || exit 1; done   # по адресу: у самой подделки ещё нет ни группы, ни метки
 iptables -w 2 -t mangle -I OUTPUT 1 $G -j CONNMARK --set-xmark 0x08000000/0x08000000 || exit 1
i=0; for v in $VARS; do i=$((i + 1)); a=$(echo "$HEAD $P $(va $v)" | sed "s/QQQ/$((240 + i))/"); set -f; $M/bin/nfqws2-arm64 $a > $D/nq.$i 2>&1 & NPS="$NPS $!"; set +f
 iptables -w 2 -t mangle -I POSTROUTING 1 -o $W -p udp --dport 443 -m owner --uid-owner 0 --gid-owner $((3940 + i)) -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $((240 + i)) --queue-bypass; done
sleep 1.5; for p in $NPS; do kill -0 $p 2>/dev/null || { echo "nfqws2 не встал"; tail -n 3 $D/nq.*; exit 1; }; done
tcpdump -i $W -n -s 80 -U -w $D/${OUT:-q}.pcap "udp port 443 and ($HF)" 2>/dev/null & NPS="$NPS $!"; sleep 0.5
T=/data/data/com.termux/files; i=0; for v in $VARS; do i=$((i + 1)); case $v in r[0-9]*_t*) x=${v#r}; $VG $((3940 + i)) -c "LD_LIBRARY_PATH=$T/usr/lib exec $T/usr/bin/python3 $D/qrace.py $W ${x%_t*} $RACKS" > $D/race.txt 2>&1 & NPS="$NPS $!"; sleep 1.5; RV=$v ;; esac; done
k=1; while [ $k -le $N ]; do n=0; for r in $RACKS; do n=$((n + 1)); i=0; for v in $VARS; do i=$((i + 1))
  via="--interface $W --resolve $H:443:$r"; [ "$v" = "$RV" ] && via="--connect-to $H:443:127.0.0.1:$((20999 + n))"
  ( echo "Q $k $v $r $($VG $((3940 + i)) -c "$C -s -k -o /dev/null -m 4 --http3-only $via -w '%{http_code} %{time_appconnect} %{local_port}' https://$H/generate_204"; echo " $?")" | tr '\n' ' ' > $D/r.$k.$n.$i ) & R="$R $!"; done; sleep 0.25; done; wait $R; R=""; k=$((k + 1)); done
for f in $D/r.*; do cat $f; echo; done > $O; rm -f $D/r.*; echo "отказов отправки: $(cat $D/nq.* | grep -c "not permitted")"; echo "Q-queue $(grep -E '^ *24[0-9]|^ *25[0-2]' /proc/net/netfilter/nfnetlink_queue | awk '{print $1":"$8}' | tr '\n' ' ')"; chmod 644 $D/*
