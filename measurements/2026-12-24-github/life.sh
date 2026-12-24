#!/system/bin/sh
# 24.12 — обрыв на 2–3-й секунде у Fastly/Akamai: стенд 22.12 (fr.sh), другой запрос. 22.12 — запас прочности основной стратегии: форма v6 та же, меняется только способ порчи подделок.
# Все варианты идут ОДНОВРЕМЕННО: у каждого свой nfqws2, очередь (221+) и gid (3961+), метки conntrack не нужны.
# Запуск: D=<каталог> N=<кругов> VARS="…" SITES="…" sh fr.sh ; нечётный круг — обычный ClientHello, чётный — большой.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb
D=${D:-/data/local/tmp/fr1224}; O=$D/${OUT:-fr.txt}; mkdir -p $D
W=$(grep '^wan=' $M/status | cut -d= -f2)
CA=/apex/com.android.conscrypt/cacerts
VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
N=${N:-4}; TO=${TO:-5}; PAR=${PAR:-3}; BIG=${BIG-X25519MLKEM768:X25519}
G0=${G0:-3960}; GR=$((G0 + 1))-$((G0 + 19)); Q0=${Q0:-220}   # второй стенд рядом: G0=3930 Q0=240
SITES=${SITES:-"rutracker.org nnmclub.to www.linkedin.com www.patreon.com www.facebook.com www.instagram.com discord.com x.com medium.com meduza.io www.cloudflare.com www.wikipedia.org"}
VARS=${VARS:-"v6 dis v6r1 fack fmd5 fsum fttl ovl hfs"}
# RACKS + H — вместо сайтов адреса стоек googlevideo с одним именем H, запрос /generate_204. Метка 0x08000000 — как у проверок
# модуля: демон не считает такие соединения мёртвыми (её же ловит scan.sh — не запускать на :00/:15/:30/:45)
UP=/; [ -n "$RACKS" ] && UP=/generate_204
CMK="-o $W -m owner --uid-owner 0 --gid-owner $GR -j CONNMARK --set-xmark 0x08000000/0x08000000"
NPS=""
# ответы сервера — в ту же очередь (по порту телефона LP+100·i): без них ip_autottl не знает расстояния и подделка летит до сервера
LP=${LP:-45000}   # без --interface: с именем интерфейса curl молча бросает --local-port
RI() { echo "PREROUTING -i $W -p tcp --sport 443 --dport $((LP + $1 * 100)):$((LP + $1 * 100 + 99)) -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:15 -j NFQUEUE --queue-num $((Q0 + $1)) --queue-bypass"; }
clean() {
    for p in $NPS; do kill $p 2>/dev/null; done
    i=1; while [ $i -le 18 ]; do iptables -w 2 -t mangle -D $(RI $i) 2>/dev/null; i=$((i + 1)); done
    i=1; while [ $i -le 19 ]; do
        while iptables -w 2 -t mangle -D POSTROUTING -o $W -m owner --gid-owner $((G0 + i)) -p tcp --dport 443 -m mark ! --mark 0x40000000/0x40000000 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -j NFQUEUE --queue-num $((Q0 + i)) --queue-bypass 2>/dev/null; do :; done
        i=$((i + 1))
    done
    while iptables -w 2 -t mangle -D VPN_ZAPRET -m owner --gid-owner $GR -j RETURN 2>/dev/null; do :; done
    while iptables -w 2 -t mangle -D OUTPUT $CMK 2>/dev/null; do :; done
    while iptables -w 2 -t nat -D OUTPUT -m owner --uid-owner 0 --gid-owner $GR -p tcp -j RETURN 2>/dev/null; do :; done
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O
ps -A -o ARGS | grep -q '[z]apret/scan.sh' && { echo "идёт подбор/сторож модуля — не мешаю"; exit 1; }
iptables -w 2 -t nat -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner $GR -p tcp -j RETURN || exit 1
iptables -w 2 -t mangle -I VPN_ZAPRET 1 -m owner --gid-owner $GR -j RETURN || exit 1

[ -n "$RACKS$BODY" ] && { iptables -w 2 -t mangle -I OUTPUT 1 $CMK || exit 1; }
[ -n "$RACKS" ] && { for x in $RACKS; do echo "$x $x"; done > $D/ips; }
FULL=$( ( ZAPRET2_DIR="$M/zapret2"; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 QQQ ) )
HEAD=${FULL%%--filter-tcp*}
T="--filter-tcp=443 --filter-l7=tls --payload=tls_client_hello"
SY="--new --filter-tcp=443 --payload=empty --lua-desync=synack:repeats=2"
# видеопрофиль: две нулевые подделки с порчей $1 и $2, разрез посередине имени (ядро v6 — ack + ack)
GV() { echo "$HEAD $T --lua-desync=fake:blob=0x00000000:$1:fool=fool_nots --lua-desync=fake:blob=0x00000000:$2:fool=fool_nots --lua-desync=multisplit:pos=midsld $SY"; }
SH="--lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"
F() { echo "$HEAD $T --lua-desync=fake:blob=stun_fake:repeats=2:$1 --lua-desync=fake:blob=tls_max:repeats=2:$1 $SH $SY"; }
vargs() {
    case "$1" in
        S_*)  ( ZAPRET2_DIR="$D/z2"; . $M/lib/zapret.sh; zapret2_scan_args ${1#S_} QQQ ) ;;   # файл стратегии из $D/z2 штатным сборщиком
        f_*)  F $(fo ${1#f_}) ;;
        g1_*) GV $(fo ${1#g1_}) DEL | sed 's/ --lua-desync=fake:blob=0x00000000:DEL:fool=fool_nots//' ;;   # одна подделка
        gp_*) GV $(fo back) $(fo back) | sed "s/pos=midsld/& --lua-desync=fake:blob=0x00000000:$(fo ${1#gp_})/" ;;   # ядро v6 + подделка ПОСЛЕ ClientHello
        g_*)  a=${1#g_}; GV $(fo ${a%%_*}) $(fo ${a#*_}) ;;
        raw)  echo "$HEAD $T --lua-desync=pass" ;;   # очередь есть, но правило не ставится (ниже)
        z)    echo "$HEAD $T --lua-desync=pass" ;;
        v6)   echo "$FULL" ;;
        dis)  echo "$HEAD $T $SH $SY" ;;                    # v6, если ТСПУ выбрасывает все подделки
        v6r1) F tcp_ts=-10000 | sed 's/repeats=2:tcp_ts/repeats=1:tcp_ts/g' ;;
        fack) F tcp_ack=-66000 ;;
        fmd5) F tcp_md5 ;;
        fsum) F badsum ;;
        fseq) F tcp_seq=-10000 ;;
        fat*) F tcp_ack=-66000:ip_ttl=${1#fat} ;;           # ack, но до сервера не долетает
        fttl*) F ip_ttl=${1#fttl} ;;                        # подделка безупречна, просто не долетает до сервера
        ovl)  echo "$HEAD $T --lua-desync=multisplit:pos=midsld:seqovl=664:seqovl_pattern=tls_max $SY" ;;   # подделок нет: чужое имя — в перекрытии слева от окна
        ovl1) echo "$HEAD $T --lua-desync=multisplit:pos=1,midsld:seqovl=664:seqovl_pattern=tls_max $SY" ;;
        hfs)  echo "$HEAD $T --lua-desync=hostfakesplit:host=max.ru:tcp_ts=-10000:repeats=2 $SY" ;;
        ovls) echo "$HEAD $T --lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1:seqovl=664:seqovl_pattern=tls_max $SY" ;;
        # смесь + перекрытие вместо беспорядка: если ТСПУ отбракует все подделки, остаётся чистый ovl
        mo_*) a=${1#mo_}; b=${a#*_}; a=${a%%_*}
              echo "$HEAD $T --lua-desync=fake:blob=stun_fake:$(fo $a) --lua-desync=fake:blob=stun_fake:$(fo $b) --lua-desync=fake:blob=tls_max:$(fo $a) --lua-desync=fake:blob=tls_max:$(fo $b) --lua-desync=multisplit:pos=midsld:seqovl=664:seqovl_pattern=tls_max $SY" ;;
        # смесь: у каждой пары подделок два независимых способа порчи, число пакетов как у v6 (4)
        mx_*) a=${1#mx_}; b=${a#*_}; a=${a%%_*}; a=$(fo $a); b=$(fo $b)
              echo "$HEAD $T --lua-desync=fake:blob=stun_fake:$a --lua-desync=fake:blob=stun_fake:$b --lua-desync=fake:blob=tls_max:$a --lua-desync=fake:blob=tls_max:$b $SH $SY" ;;
        r1_*) F $(fo ${1#r1_}) | sed 's/repeats=2:/repeats=1:/g' ;;   # то же, но одна половина смеси «отбракована»
    esac
}
fo() { case "$1" in ts) echo tcp_ts=-10000 ;; ack) echo tcp_ack=-66000 ;; md5) echo tcp_md5 ;; sum) echo badsum ;; seq) echo tcp_seq=-10000 ;; nots) echo tcp_seq=-10000:tcp_ack=-66000 ;; back) echo tcp_ack=-66000:tcp_ts_up ;; up*) echo tcp_ack=${1#up} ;; ttl*) echo ip_ttl=${1#ttl} ;; esac; }

# адреса — через DoH мимо AdGuard, ECS как у модуля (Мета без него даёт другие адреса)
ipof() { e=""; case "$1" in *facebook*|*instagram*) e="&edns_client_subnet=185.15.56.0/24" ;; esac; $VG $((G0 + 19)) -c "curl -s -m 5 --capath $CA --interface $W 'https://8.8.8.8/resolve?name=$1&type=A$e'" | grep -oE '"data": ?"[0-9.]+"' | head -1 | grep -oE '[0-9.]+'; }
if [ ! -s $D/ips ]; then for s in $SITES; do ( ip=$(ipof $s); [ -n "$ip" ] && echo "$s $ip" > $D/ip.$s ) & done; wait; cat $D/ip.* > $D/ips; fi
sed 's/^/IP /' $D/ips >> $O
i=0
for v in $VARS; do
    i=$((i + 1)); a=$(vargs $v | sed "s/QQQ/$((Q0 + i))/"); [ -n "$a" ] || { echo "нет варианта $v"; exit 1; }
    echo "V $v ${a#*vpn-tether.lua }" >> $O
    set -f; $NQ $a > $D/nq.$i 2>&1 & NPS="$NPS $!"; set +f
    [ $v = raw ] || iptables -w 2 -t mangle -I POSTROUTING 1 -o $W -m owner --gid-owner $((G0 + i)) -p tcp --dport 443 -m mark ! --mark 0x40000000/0x40000000 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -j NFQUEUE --queue-num $((Q0 + i)) --queue-bypass
    [ $v = raw ] || iptables -w 2 -t mangle -I $(RI $i)
done
NV=$i; sleep 1.5
for p in $NPS; do kill -0 $p 2>/dev/null || { echo "nfqws2 не встал:"; tail -n 2 $D/nq.*; exit 1; }; done
[ -n "$PCAP" ] && { tcpdump -i $W -n -s 160 -U -w $D/$PCAP "tcp port 443" 2>/dev/null & NPS="$NPS $!"; }

# BODY="имя/путь …" (вместе с SITES из тех же имён) — страница целиком: rc 0 = докачана; поля: код, TCP, TLS, первый байт, всего, байт
# 24.12: 5 запросов одним соединением с шагом STEP (1) с, NR — сколько; ответ — строка из «+» (ответил тем же), «N» (новым), «-» (молчит)
one() {   # gid имя адрес кривые
    u=https://$2/robots.txt; OO=; UU=; q=0; while [ $q -lt ${NR:-5} ]; do OO="$OO -o /dev/null"; UU="$UU $u"; q=$((q+1)); done; $VG $1 -c "$M/bin/curl -sk $OO -m 4 --rate $((3600 / ${STEP:-1}))/h ${4:+--curves $4} --local-port $((LP + ($1 - G0) * 100))-$((LP + ($1 - G0) * 100 + 99)) --resolve $2:443:$3 -w '%{http_code} %{num_connects}\n' $UU" 2>/dev/null | awk '{c="+"; if(NR>1 && $2!="0")c="N"; if($1=="000")c="-"; printf "%s", c}'
}
site() {  # круг кривые имя адрес — все варианты разом
    j=0; for v in $VARS; do j=$((j + 1)); ( echo "R $1 $v $3 $(one $((G0 + j)) $3 $4 $2)" > $D/r.$3.$j ) & done; wait
}
k=1
while [ $k -le $N ]; do
    c=""; [ $((k % 2)) = 0 ] && c=$BIG
    n=0; pp=""
    while read -r s ip; do
        site $k "$c" $s $ip & pp="$pp $!"; n=$((n + 1))
        [ $((n % PAR)) = 0 ] && { wait $pp; pp=""; }
    done < $D/ips
    [ -n "$pp" ] && wait $pp
    cat $D/r.* >> $O; rm -f $D/r.*
    k=$((k + 1))
done
i=0; for v in $VARS; do i=$((i + 1)); echo "Q $v $(awk -v q=$((Q0 + i)) '$1 == q { print $8 }' /proc/net/netfilter/nfnetlink_queue)" >> $O; done
echo "готово $(date +%T)" >> $O

awk '$1=="R"{v=$3;h=$4;r=$5; if(r==""||substr(r,1,1)!="+"){x[v,h]++;X[v]++} else if(r !~ /[N-]/){g[v,h]++;G[v]++} else {b[v,h]++;B[v]++} V[v]=1;H[h]=1} END{for(v in V)printf "%-10s целы %d, обрыв %d, не открылось %d\n",v,G[v],B[v],X[v]; for(h in H){printf "%-26s",h; for(v in V)printf " %s %d/%d/%d",v,g[v,h],b[v,h],x[v,h]; print ""}}' $O; grep '^R' $O | head -4; grep '^Q' $O | tr '\n' ' '
