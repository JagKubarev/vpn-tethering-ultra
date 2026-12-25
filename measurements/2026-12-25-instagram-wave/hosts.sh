#!/system/bin/sh
# Волны по расписанию: раз в 12 с по одному новому соединению к разным сервисам; обход — как у приложений (o), мимо обхода (b, только ненужный обходу или
# не закрытый по имени). hosts.sh [секунд]; журнал — /data/local/tmp/hosts.log: H время сервис код/TLS …
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; V=$M/bin/vtgid-arm64; C=$M/bin/curl; L=/data/local/tmp/hosts.log; O="-m owner --uid-owner 0 --gid-owner"; T=/data/local/tmp/hs.$$; mkdir $T
R() { for g in 3977 3978; do $I -t nat $1 OUTPUT $O $g -p tcp -j RETURN; done; }
mb() { $I -t mangle $1 VPN_ZAPRET $O 3978 -j RETURN 2>/dev/null; }
trap 'R -D 2>/dev/null; mb -D; pkill -P $$ 2>/dev/null; rm -rf $T; echo "СТОП $(date +%T)" >> $L' EXIT; trap 'exit 1' INT TERM HUP; R -I; echo "СТАРТ $(date "+%d.%m %T %z")" >> $L
# имя или адрес: чужое имя (ya.ru) на адрес Википедии, её порт 80, её имя на адрес Яндекса (сертификат чужой, важен сам ответ)
ip4() { ping -c1 -W2 $1 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'; }
WI=$(ip4 ru.wikipedia.org); YA=$(ip4 ya.ru); echo "АДРЕСА wiki $WI ya $YA" >> $L
X() { case $1 in wikiIP_имя_ya) echo "--resolve ya.ru:443:$WI";; yaIP_имя_wiki) echo "--resolve ru.wikipedia.org:443:$YA";; esac; }
$V 3978 -c "$C -sk -m 5 --rate 12/m -o /dev/null -w '%{stderr}%{num_connects} %{exitcode} %{time_total}\n' 'https://ru.wikipedia.org/robots.txt?[1-1600]'" 2>&1 >/dev/null | while read z; do echo "D $(date +%T) wiki_долгое $z" >> $L; done &
LG=$!
S="wikiIP_имя_ya=3978=ya.ru yaIP_имя_wiki=3978=ru.wikipedia.org wiki_80=3978=http:ru.wikipedia.org wiki_o=3977=ru.wikipedia.org wiki_b=3978=ru.wikipedia.org wikimedia_o=3977=upload.wikimedia.org github_o=3977=github.com cf_o=3977=www.cloudflare.com fastly_o=3977=www.fastly.com reddit_o=3977=www.reddit.com amazon_o=3977=aws.amazon.com ms_o=3977=www.microsoft.com apple_o=3977=www.apple.com steam_o=3977=store.steampowered.com ya_b=3978=ya.ru"
t0=$(date +%s); while [ $(( $(date +%s)-t0 )) -lt ${1:-7200} ]; do mb -C || mb -I; n=$(date +%T); w=""
 for s in $S; do ( k=${s%%=*}; x=${s#*=}; h=${x#*=}; u=https://$h; case $h in http:*) u=http://${h#http:};; esac; $V ${x%%=*} -c "$C -sk -o /dev/null -m 5 -w '%{http_code}/%{time_appconnect}/%{exitcode}' $(X $k) $u/robots.txt" > $T/$k 2>/dev/null ) & w="$w $!"; done; wait $w
 l="H $n"; for s in $S; do k=${s%%=*}; l="$l $k $(cat $T/$k)"; done; echo "$l" >> $L
 # Википедия молчит четвёртый круг подряд — раз за волну: что фильтр считает началом соединения
 case "$(cat $T/wiki_b)$(cat $T/wikiIP_имя_ya)" in 000*000/*) z=$((z+1));; *) z=0;; esac
 [ $z = 4 ] && sh /data/local/tmp/long.sh $WI 185.15.59.240 >> $L 2>&1
 sleep 9; done
