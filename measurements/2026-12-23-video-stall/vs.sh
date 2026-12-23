# Обычные видео: одна ссылка — разные способы разом. Два куска подряд по одному соединению (0–300 КБ, потом с 3 МБ 200 КБ).
#   race — гонка TCP модуля (vtrace), mod — как модуль без гонки (стойкам списка малое окно), seq/ack — свой nfqws2 без окна
#   и гонки: подделки со сдвигом seq (нынешние для googlevideo) / с плохим ack (до 22.12), quic — uid YouTube (стойкам списка гонка QUIC)
#   qold/qnew — свой vtqrace: прежняя гонка QUIC «8 1 8» (vtqrace.old) / разведка порта «8 500 16 1»; нужен включённый vtq.sh
# Ссылки — $D/urls (links.sh) ("id url"), в репозиторий не класть. VARS="…" N=кругов sh vs.sh
D=/data/local/tmp/vs1223; M=/data/adb/modules/vpn-to-hotspot-usb; I="/system/bin/iptables -w 2"; W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p')
VARS=${VARS:-"race mod seq ack quic"}; N=${N:-3}; VG=$M/bin/vtgid-arm64; C=$D/curl; NPS=""; GR=3971-3974
QR="-o $W -p tcp --dport 443 -m mark ! --mark 0x40000000/0x40000000 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"
q=0; for v in qold qnew; do q=$((q+1)); case " $VARS " in *" $v "*) ;; *) continue ;; esac
 [ $v = qold ] && a="vtqrace.old $W 5371 8 1 8" || a="vtqrace $W 5372 8 500 16 1"; $VG 3989 -c "exec /data/local/tmp/vtq/$a" > /data/local/tmp/vs1223/$v.log 2>&1 & NPS="$NPS $!"; done
clean() { trap '' INT TERM HUP; for i in 1 2; do $I -t nat -D OUTPUT -p udp --dport 443 -m owner --gid-owner $((3974+i)) -j REDIRECT --to-ports $((5370+i)) 2>/dev/null; done; for p in $NPS; do kill $p 2>/dev/null; done
 for i in 3 4; do $I -t mangle -D POSTROUTING -m owner --gid-owner 397$i $QR -j NFQUEUE --queue-num 26$i --queue-bypass 2>/dev/null; done
 $I -t mangle -D VPN_ZAPRET -m owner --gid-owner 3973-3974 -j RETURN 2>/dev/null; $I -t nat -D OUTPUT -m owner --gid-owner $GR -j RETURN 2>/dev/null
 $I -t nat -D OUTPUT -p tcp --dport 443 -m owner --gid-owner 3971 -j REDIRECT --to-ports 5358 2>/dev/null
 $I -t mangle -D OUTPUT -o $W -p tcp -m owner --gid-owner $GR -j CONNMARK --set-xmark 0x08000000/0x08000000 2>/dev/null; }
ps -A -o ARGS | grep -q '[z]apret/scan.sh' && { echo "идёт проверка модуля"; exit 1; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
cp $M/bin/curl $C; chmod 755 $D $C; : > $D/out
for i in 1 2; do $I -t nat -I OUTPUT 1 -p udp --dport 443 -m owner --gid-owner $((3974+i)) -j REDIRECT --to-ports $((5370+i)); done
$I -t nat -I OUTPUT 1 -m owner --gid-owner $GR -j RETURN; $I -t nat -I OUTPUT 1 -p tcp --dport 443 -m owner --gid-owner 3971 -j REDIRECT --to-ports 5358
$I -t mangle -I VPN_ZAPRET 1 -m owner --gid-owner 3973-3974 -j RETURN || exit 1
$I -t mangle -I OUTPUT 1 -o $W -p tcp -m owner --gid-owner $GR -j CONNMARK --set-xmark 0x08000000/0x08000000
FULL=$( ( ZAPRET2_DIR="$M/zapret2"; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 QQQ ) ); HEAD=${FULL%%--filter-tcp*}
GV() { echo "$HEAD --filter-tcp=443 --filter-l7=tls --payload=tls_client_hello --lua-desync=fake:blob=0x00000000:$1:fool=fool_nots --lua-desync=fake:blob=0x00000000:$1:fool=fool_nots --lua-desync=multisplit:pos=midsld --new --filter-tcp=443 --payload=empty --lua-desync=synack:repeats=2"; }
for i in 3 4; do case " $VARS " in *" seq "*|*" ack "*) ;; *) continue ;; esac; [ $i = 3 ] && a=tcp_seq=-10000 || a=tcp_ack=-66000:tcp_ts_up; set -f; $M/bin/nfqws2-arm64 $(GV $a | sed "s/QQQ/26$i/") > $D/nq.$i 2>&1 & NPS="$NPS $!"; set +f
 $I -t mangle -I POSTROUTING 1 -m owner --gid-owner 397$i $QR -j NFQUEUE --queue-num 26$i --queue-bypass || exit 1; done
sleep 1.2; for p in $NPS; do kill -0 $p 2>/dev/null || { tail -n 2 $D/nq.*; exit 1; }; done
n=0; while read -r id u; do n=$((n+1));
 # два запроса по одному соединению: range в самой ссылке (&range=), как у плеера
 printf 'url = "%s&range=0-299999"\noutput = "/dev/null"\nurl = "%s&range=3000000-3199999"\noutput = "/dev/null"\n' "$u" "$u" > $D/k.$n; chmod 644 $D/k.$n; done < $D/urls
FMT='%{http_code} %{size_download} %{time_appconnect} %{time_starttransfer} %{time_total} %{num_connects};'
one() { h=$2; a=$3; o="-s -k -m 4.5 --resolve $h:443:$a -K $D/k.$4 -w '$FMT'"
 case $1 in race) $VG 3971 -c "$C --http1.1 $o" 2>/dev/null; return ;;   # без --interface: привязанный сокет на 127.0.0.1 не попадает
  qold) $VG 3975 -c "$C --http3-only $o" 2>/dev/null; return ;; qnew) $VG 3976 -c "$C --http3-only $o" 2>/dev/null; return ;;
  mod) g=3972 ;; seq) g=3973 ;; ack) g=3974 ;; quic) su 10200 -c "$C --http3-only $o" 2>/dev/null; return ;; esac
 $VG $g -c "$C --http1.1 --interface $W $o" 2>/dev/null; }
k=0; while [ $k -lt $N ]; do k=$((k+1)); n=0; p=""; while read -r id h a l; do n=$((n+1)); case " $SKIP " in *" $n "*) continue ;; esac
 for v in $VARS; do ( echo "R $k $v $a $l $(one $v $h $a $n)" >> $D/out ) & p="$p $!"; done; [ $((n % 4)) = 0 ] && { wait $p; p=""; }; done < $D/racks; [ -n "$p" ] && wait $p; done   # пустой wait ждал бы vtqrace, а он сам не кончается
cat $D/out
