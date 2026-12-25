#!/system/bin/sh
# Какие отдельные приёмы обхода проходят в этой сети: по одному, а не готовыми стратегиями (идея — saitkul/tspu-class-test,
# код свой). Рабочий обход не трогает: свои очереди 281–284 и группы 3981–3984, только запросы root. Нужен включённый обход
# модуля: Lua берётся из его nfqws2. sh classtest.sh ; вывод — строки «приём сайт исход», разбор — classtest.py
M=/data/adb/modules/vpn-to-hotspot-usb; IPT="iptables -w 5"; LANES="1 2 3 4"; J=""
# только сайты Cloudflare; YouTube нельзя: голые запросы к нему сторож модуля принимает за молчащий сервер (25.12)
SITES="rutracker.org discord.com www.linkedin.com"
P=$(pgrep -f 'qnum=200' | head -1); [ -n "$P" ] || { echo "ERR обход модуля не запущен"; exit 1; }
XL="$(tr '\0' '\n' < /proc/$P/cmdline | grep -- '--lua-init=')"
# шаблоны подделок — свои, а не из cmdline: у каждой стратегии они разные, без tls_max подделка молча не уходила (25.12, Дом.ру)
B=$M/zapret2/blobs; XB="--blob=ct_max:@$B/tls_clienthello_max_ru.bin --blob=ct_google:@$B/tls_clienthello_www_google_com.bin"
for f in tls_clienthello_max_ru tls_clienthello_www_google_com; do [ -s $B/$f.bin ] || { echo "ERR нет $B/$f.bin"; exit 1; }; done
rule() { echo "-p tcp --dport 443 -m owner --gid-owner 398$1 -m mark ! --mark 0x40000000/0x40000000 -m connbytes --connbytes 1:40 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num 28$1 --queue-bypass"; }
nat() { $IPT -t nat $1 OUTPUT $3 -p tcp -m owner --uid-owner 0 --gid-owner $2 -j RETURN; }
off() { trap '' EXIT; for l in $LANES; do $IPT -t mangle -D POSTROUTING $(rule $l) 2>/dev/null; nat -D 398$l 2>/dev/null; done; nat -D 3998 2>/dev/null; [ -n "$J" ] && kill $J 2>/dev/null; pkill -f "nfqws2-arm64 --qnum=28[1-4] " 2>/dev/null; }
trap off EXIT; trap 'exit 1' INT TERM HUP
for l in $LANES; do $IPT -t mangle -I POSTROUTING 1 $(rule $l); nat -I 398$l 1; done; nat -I 3998 1
ip4() { su 2000 -c "ping -c1 -W2 $1" 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'; }
req() { # группа имя адрес -> исход
 local o r; o=$(su -g $1 -c "curl -vk -m 5 -o /dev/null -w 'КОД=%{http_code}/%{exitcode}' --resolve $2:443:$3 https://$2/" 2>&1)
 case "$o" in *WRONG_VERSION*) r=подмена ;; *"Connected to"*КОД=000/28*) r=молчит ;; *КОД=000/28*) r=нет_tcp ;; *"reset by peer"*|*SSL_ERROR_SYSCALL*) r=rst ;; *КОД=000*) r=ошибка$(echo "$o" | sed -n 's/.*КОД=000\/\([0-9]*\).*/\1/p') ;; *) r=ok ;; esac; echo $r; }
echo "СЕТЬ $(ip route get 77.88.8.8 | sed -n '1s/.* dev \([^ ]*\).*/\1/p') $(date '+%d.%m %T')"
# 25.12 Сибирские сети: после пачки соединений с закрытыми именами адрес сервера глохнет целиком (TCP не встаёт и с безобидным
# именем) — на общем адресе мерили бы эту паузу. Поэтому каждый запрос идёт на свой адрес Cloudflare (любой отдаёт любой свой сайт)
BASE=$(( $(sed 's/\..*//' /proc/uptime) % 5000 ))
ad() { local n=$((BASE + $1)); echo "104.$((16 + n % 4)).$((20 + n * 7 % 200)).$((10 + n * 13 % 230))"; }   # номер -> адрес (104.20, .22, .23 не отвечают)
echo "АДРЕСА с номера $BASE"
YA=$(ip4 ya.ru); echo "R 0_контроль ya.ru $(req 3998 ya.ru $YA)"
n=900; for h in $SITES; do for k in 1 2; do n=$((n+1)); ( a=$(ad $n); echo "R 0_без_обхода $h $(req 3998 $h $a)"; echo "R 0_чужое_имя $h $(req 3998 example.com $a)" ) & done; done; wait
D=--lua-desync=; F=:fool=fool_nots; FK="${D}fake:blob=ct_max:repeats=2"; N7="${D}multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"; TS=:tcp_ts=-10000$F
one() { # дорожка номер название приёмы… ; номер — свои адреса на каждый запрос
 local l=$1 c=$(($2 * 20)) n=$3 p k h w=""; shift 3
 [ -f /data/local/tmp/classtest.stop ] && return
 $M/bin/nfqws2-arm64 --qnum=28$l --uid=0:3998 --bind-fix4 $XL $XB --filter-tcp=443 --filter-l7=tls --payload=tls_client_hello "$@" >/dev/null 2>&1 & p=$!; sleep 1
 kill -0 $p 2>/dev/null || { echo "R $n - не_запустился"; return; }
 for k in 1 2 3; do for h in $SITES; do c=$((c+1)); ( echo "R $n $h $(req 398$l $h $(ad $c))" ) & w="$w $!"; done; done
 wait $w; kill $p; wait $p 2>/dev/null
 # контроль после каждого приёма: пропала сама сеть — дальше не мерить
 k=$(req 3998 ya.ru $YA); echo "R 0_контроль ya.ru $k"; [ "$k" = ok ] || { echo "ERR контроль не ответил после $n — стоп"; touch /data/local/tmp/classtest.stop; }; }
SY="--new --filter-tcp=443 --payload=empty ${D}synack:repeats=2"
lane1() { one 1 1 1_разрез_по_порядку ${D}multisplit:pos=1,midsld; one 1 2 1_нарезка_7_наоборот $N7; one 1 3 1_перекрытие_seqovl ${D}multisplit:pos=1:seqovl=568:seqovl_pattern=ct_max; }
lane2() { one 2 4 2_подделка_ts $FK$TS; one 2 5 2_подделка_seq $FK:tcp_seq=-10000; one 2 6 2_подделка_ack $FK:tcp_ack=-66000; one 2 7 2_подделка_md5 $FK:tcp_md5; }
lane3() { one 3 8 2_подделка_badsum $FK:badsum; one 3 9 3_ts+нарезка $FK$TS $N7; one 3 10 3_md5+нарезка $FK:tcp_md5 $N7; one 3 11 3_ack+нарезка $FK:tcp_ack=-66000 $N7; }
lane4() { one 4 12 3_подмена_имени_hfs ${D}hostfakesplit:host=ya.ru:repeats=4:tcp_ts=-600000$F; one 4 13 3_имя_google_ts ${D}fake:blob=ct_google:repeats=2$TS $N7; one 4 14 4_ts+нарезка+synack $FK$TS $N7 $SY; }
rm -f /data/local/tmp/classtest.stop
# дорожки — в этом же шелле нельзя (wait), каждая своей подоболочкой; их nfqws2 снимаются в one, при обрыве — в off
(trap - EXIT; lane1) & J="$!"; (trap - EXIT; lane2) & J="$J $!"; (trap - EXIT; lane3) & J="$J $!"; (trap - EXIT; lane4) & J="$J $!"; wait $J
# обрыв посреди загрузки (~16 КБ) у зарубежных хостингов, без обхода: 100 КБ
fz() { echo "F $1 $(su -g 3998 -c "curl -sk -m 7 -r 0-99999 -o /dev/null -w '%{size_download}Б rc=%{exitcode} %{time_total}с' $2")"; }
fz Cloudflare 'https://speed.cloudflare.com/__down?bytes=100000' & fz OVH https://proof.ovh.net/files/1Mb.dat & fz Hetzner https://fsn1-speed.hetzner.com/100MB.bin & fz Vultr https://fra-de-ping.vultr.com/vultr.com.100MB.bin & wait
echo "КОНЕЦ $(date +%T)"
