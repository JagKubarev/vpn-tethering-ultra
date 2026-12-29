#!/system/bin/sh
# ============================================================================
# Подбор стратегии nfqws2 (перебор готовых, проверка на живом канале).
#
#   scan.sh quick|full "сайт1 сайт2 ..."
#   scan.sh quic             проходит ли QUIC YouTube с подделкой в этой сети
#                            (итог — ZQUIC, показывает WebUI, подделку не включает)
#   scan.sh sites ["сайт ..."]  сайтам, которых основная стратегия не
#                            открывает, — своя (ZALT); без списка — сайты из
#                            списков zapret (демон, раз в ~6 ч)
#   scan.sh check            сторож (демон, раз в ~15 мин): работает ли
#                            стратегия сети; нет — прежние рабочие из истории,
#                            потом быстрый подбор. Журнал: $EVENTS.
#
# Проверяются только запросы самого сканера (root, curl --interface <WAN>)
# через отдельную очередь NFQUEUE: трафик телефона и раздачи не трогается.
# На время сканирования root-TCP идёт мимо AdGuard (его прокси подменяет
# сертификаты) — после окончания всё снимается (trap).
#
# Результаты: $OUT.status (КЛЮЧ=значение) и $OUT.results:
#   ok|всего|сломал|сред_мс|z2:стратегия|этап|подробности|мс_YouTube|мс_Discord
# Стратегия — «z2:<имя файла>» из zapret2/strategies.
# ============================================================================
MODDIR="${0%/*}/.."
[ -f "$MODDIR/service.sh" ] || MODDIR=/data/adb/modules/vpn-to-hotspot-usb
# Дочерние запросы сканера получают отдельную группу. UID остаётся root для --interface.
# По ней правила ниже берут только соединения сканера (02.12: по «root, кроме dnsproxy» в очередь кандидата
# попадали соединения AdGuard к видеосерверам, их рвал сторож YouTube). SCAN_OWN — метка и очередь,
# SCAN_ALL — мимо AdGuard и QUIC; vtgid не запустился — как до 02.12 (ревью 03.12: exec без проверки ронял подбор)
SCAN_GID=3986
SCAN_OWN="--uid-owner 0 --gid-owner $SCAN_GID"; SCAN_ALL=$SCAN_OWN
if ! grep -q "^Gid:[[:space:]]*$SCAN_GID[[:space:]]" /proc/self/status; then
    case "$(uname -m)" in aarch64|arm64) vg=vtgid-arm64 ;; *) vg=vtgid-arm ;; esac
    if [ -z "$SCAN_REEXEC" ] && [ -x "$MODDIR/bin/$vg" ] && "$MODDIR/bin/$vg" "$SCAN_GID" -c true 2>/dev/null; then
        SCAN_REEXEC=1 SCAN_SCRIPT=$0 SCAN_MODE=${1:-quick} SCAN_SITES=$2
        export SCAN_REEXEC SCAN_SCRIPT SCAN_MODE SCAN_SITES
        exec "$MODDIR/bin/$vg" "$SCAN_GID" -c 'exec /system/bin/sh "$SCAN_SCRIPT" "$SCAN_MODE" "$SCAN_SITES"'
    fi
    SCAN_OWN="--uid-owner 0 ! --gid-owner 3999"; SCAN_ALL="--uid-owner 0"
fi
PATH="$PATH:$MODDIR/bin"; export PATH   # curl: нет системного — свой из модуля
BB=/data/adb/ksu/bin/busybox
[ -x "$BB" ] || BB=/data/adb/magisk/busybox
[ -x "$BB" ] || BB=/data/adb/ap/bin/busybox
# в Android 8 нет awk (MT6580, 04.11): этот скрипт идёт под mksh, не под busybox. А awk 20121220
# (Android 9, Redmi 4X, 09.11) падает (SIGSEGV) на любом унарном «!»: !s[$1]++, !/…/, exit !(…)
( echo x | awk '!/y/' ) >/dev/null 2>&1 || awk() { "$BB" awk "$@"; }
ZDIR="$MODDIR/zapret"
OUT=/data/local/tmp/vpn_tether_zscan
Q=203
MODE="${1:-quick}"
MODE0="$MODE"
# сторож пишет в свои файлы: иначе через 15 минут он стирал таблицу подбора, и в
# WebUI это выглядело как новый подбор (05.11). Замок и метки — общие
OUTB=$OUT
[ "$MODE" = api ] && OUT="$OUTB.api"
[ "$MODE" = check ] && OUT=/data/local/tmp/vpn_tether_zcheck
SITES="$2"
SITES_ARG="$2"
[ -n "$SITES" ] || [ "$MODE" = sites ] || SITES="www.youtube.com i.ytimg.com youtubei.googleapis.com discord.com gateway.discord.gg x.com www.facebook.com rutracker.org www.linkedin.com ya.ru www.google.com"
# контрольные сайты без блокировок: по ним отличаем "заблокировано" от "нет связи"
for _c in ya.ru www.google.com; do case " $SITES " in *" $_c "*) ;; *) SITES="$SITES $_c" ;; esac; done
CA=/apex/com.android.conscrypt/cacerts
[ -d "$CA" ] || CA=/system/etc/security/cacerts
# адрес через DoH. 1.1.1.1 в Android 8 не проходит проверку: корня SSL.com нет в
# cacerts (MT6580, rc=60), тогда 8.8.8.8
# Мета — как у телефона: модуль спрашивает её у Google с ECS (DNS_META_EU, lib/dns.sh), а 1.1.1.1 ECS не передаёт и
# отдаёт другие адреса (04.12 YOTA: 157.240.205.x, у телефона 157.240.241.x / 57.144.x) — подбор мерил не тот адрес
META_ECS=""
if [ "$(sh "$MODDIR/service.sh" --get DNS_META_EU 2>/dev/null)" = 1 ]; then
    META_ECS=$(sh "$MODDIR/service.sh" --get DNS_META_ECS 2>/dev/null)
    case "$META_ECS" in */*|'') ;; *:*) META_ECS="$META_ECS/56" ;; *) META_ECS="$META_ECS/24" ;; esac
    META_DOMAINS=$(sed -n 's/^META_DOMAINS="\(.*\)"$/\1/p' "$MODDIR/lib/dns.sh")
fi
doh_meta() {   # имя -> 0, если Мета (с поддоменами)
    local d
    [ -n "$META_ECS" ] || return 1
    for d in $META_DOMAINS; do case "$1" in "$d"|*".$d") return 0 ;; esac; done
    return 1
}
doh_ip() {   # имя таймаут [сколько адресов]
    local u r e=""
    doh_meta "$1" && e="https://8.8.8.8/resolve?name=$1&type=A&edns_client_subnet=$META_ECS"
    for u in $e "https://1.1.1.1/dns-query?name=$1&type=A" "https://8.8.8.8/resolve?name=$1&type=A"; do
        r=$(curl -s -m "$2" --capath "$CA" -H 'accept: application/dns-json' "$u" 2>/dev/null | grep -oE '"data":"[0-9.]+"' | head -n "${3:-1}" | grep -oE '[0-9.]+')
        [ -n "$r" ] && { echo "$r"; return 0; }
    done
    return 1
}
# --- QUIC: системный curl его не умеет, поэтому свой из модуля (HTTP/3) --------
# 05.11 на YOTA: без подделки QUIC закрыт по имени (Google и Cloudflare отвечают,
# YouTube молчит), с настоящим Initial Google проходит при любом числе повторов.
# Обход и AdGuard (REJECT UDP 443) снимаются только на время проверки, только для
# root и только на WAN. Качаем 2 МБ: важно, идёт ли видео, а не его скорость.
QC="$MODDIR/bin/curl"
QCTL="cloudflare-quic.com www.google.com"
QYT="www.youtube.com i.ytimg.com youtubei.googleapis.com"
QH=rr1---sn-gvnuxaxjvh-n8vz.googlevideo.com
ZQUIC=/data/adb/vpn_tether_zapret_quic      # ключ|название|1 подделка проходит, 0 нет|epoch
QBY=0
nq_up() { # nq_up "z2:<стратегия>" | "z2q:<её QUIC>" -> nfqws2 на очереди сканера, $NQPID
    local _i _a
    NQ_CIRC=0   # стратегия с circular — test_sites даёт не открывшимся ещё попытки
    case "$1" in
        z2:*)
            # лог прошлого прогона — вон до запуска: иначе в нём уже есть «copy_packet», ожидание
            # ниже кончалось сразу, и проверка шла, пока очередь ещё ничья (13.11: все, кроме первой, «не открыли»)
            rm -f "$TMP/nq.log"
            # сборка — те же функции, что у демона (lib/zapret.sh): стратегия ко всем сайтам набора, а
            # кандидат подбора сайтов (Z2_SITE_RUN) — тем профилем, что демон даст сайтам
            if [ "$Z2_SITE_RUN" = 1 ]; then
                _a=$(zapret2_scan_site_args "${1#z2:}" "$Q" "${CUR#z2:}") || { echo "стратегия ${1#z2:} сайтам не годится" > "$TMP/nq.log"; NQPID=""; return 1; }
            else
                _a=$(zapret2_scan_args "${1#z2:}" "$Q" "$SCAN_RAMP")
            fi
            set -f
            "$NQ2" $_a > "$TMP/nq.log" 2>&1 &
            NQPID=$!
            set +f
            NQ_CIRC=0; case "$_a" in *":lua-desync=circular"*|*"--lua-desync=circular"*) NQ_CIRC=1 ;; esac
            # nfqws2 грузит Lua и подделки: до привязки к очереди пакеты шли бы мимо (--queue-bypass)
            _i=0
            while [ $_i -lt 30 ] && kill -0 "$NQPID" 2>/dev/null && ! grep -q 'copy_packet' "$TMP/nq.log" 2>/dev/null; do sleep 0.1; _i=$((_i + 1)); done
            return 0 ;;
        z2q:*)
            # QUIC стратегии nfqws2 (quic_check): её основа и профиль QUIC
            rm -f "$TMP/nq.log"
            # нет файла стратегии или её QUIC — без обхода мерить нечего (итог был бы «не помогает»)
            _a=$(zapret2_scan_quic_args "${1#z2q:}" "$Q") || { echo "у стратегии ${1#z2q:} нет приёмов для QUIC" > "$TMP/nq.log"; NQPID=""; return 1; }
            set -f
            "$NQ2" $_a > "$TMP/nq.log" 2>&1 &
            NQPID=$!
            set +f
            _i=0
            while [ $_i -lt 30 ] && kill -0 "$NQPID" 2>/dev/null && ! grep -q 'copy_packet' "$TMP/nq.log" 2>/dev/null; do sleep 0.1; _i=$((_i + 1)); done
            return 0 ;;
    esac
}
quic_try() { # quic_try "сайт ..." -> сколько ответили по QUIC
    local h pids=""
    rm -f "$TMP"/q.*
    for h in $1; do
        (
            ip=$(sed -n "s/^$h //p" "$TMP/qips")
            [ -n "$ip" ] || exit 0
            c=$("$QC" -s -k -o /dev/null -m 5 --http3-only --interface "$WAN" --resolve "$h:443:$ip" -w '%{http_code}' "https://$h/" 2>/dev/null)
            case "$c" in ''|000) ;; *) : > "$TMP/q.$h" ;; esac
        ) &
        pids="$pids $!"
    done
    wait $pids
    ls "$TMP"/q.* 2>/dev/null | wc -l
}
quic_vid() { # скачалось ли с именем видеосервера: файл с dl.google.com
    local ip c
    for ip in $QIPS; do
        c=$("$QC" -s -k -o /dev/null -m 6 -r 0-2097151 --http3-only --interface "$WAN" --connect-to "$QH:443:$ip:443" -H 'Host: dl.google.com' \
            -w '%{http_code}' "https://$QH/linux/direct/google-chrome-stable_current_amd64.deb" 2>/dev/null)
        case "$c" in 2*) return 0 ;; esac
    done
    return 1
}
quic_rules() { # quic_rules -I|-D
    local a="$1"
    [ "$a" = -I ] && a="-I POSTROUTING 1" || a="-D POSTROUTING"
    $IPT -t mangle $a -o "$WAN" -m connmark --mark $SCMARK/$SCMARK -p udp --dport 443 $CB_OUT -m mark ! --mark 0x40000000/0x40000000 $SCAN_NQ_EXCL -j NFQUEUE --queue-num $Q --queue-bypass 2>/dev/null
    [ "$1" = -I ] && a="-I OUTPUT 1" || a="-D OUTPUT"
    $IPT $a -o "$WAN" -m owner $SCAN_ALL -p udp --dport 443 -j ACCEPT 2>/dev/null
}
quic_save() { # quic_save 1|0
    {
        [ -f "$ZQUIC" ] && K="${NETID%%"|"*}" awk -F'|' '$1 != ENVIRON["K"]' "$ZQUIC"
        printf '%s|%s|%s|%s\n' "${NETID%%"|"*}" "${NETID#*"|"}" "$1" "$(date +%s)"
    } > "$ZQUIC.tmp" && chmod 600 "$ZQUIC.tmp" && mv -f "$ZQUIC.tmp" "$ZQUIC"
}
# Метка волны Google ($OUTB.wave) — своей сети: в файле ключ сети из status. 03.12 сторож поставил её на Wi-Fi соседей
# (полумёртвая сеть: Google по HTTP есть, по HTTPS нет), а WebUI показывал «Волну» и сторож откладывал проверки уже на
# YOTA. Пустая метка (прежний формат, копии scan.sh) — как раньше, для любой сети
wave_net() { sed -n 's/^net_key=//p' "$MODDIR/status" 2>/dev/null | head -n 1; }
wave_mark() { wave_net > "$OUTB.wave"; }
wave_recent() {   # <минут> — метка этой сети моложе
    local k
    [ -n "$(find "$OUTB.wave" -maxdepth 0 -mmin -"$1" 2>/dev/null)" ] || return 1
    k=$(head -n 1 "$OUTB.wave" 2>/dev/null)
    [ -z "$k" ] || [ "$k" = "$(wave_net)" ]
}
quic_check() { # итог — в $QMSG; не понятно или нет связи — ничего не запоминаем
    local h ip b c g s1 s2 v=0 _qs
    QMSG=""
    # в волну Google YouTube молчит при любом обходе: вышло бы «подделка не помогает»
    if wave_recent 15; then
        QMSG="QUIC: недавно была волна Google — проверю позже"
        return 1
    fi
    "$QC" --version 2>/dev/null | grep -q HTTP3 || { QMSG="QUIC: в модуле curl без HTTP/3"; return 1; }
    [ "$PERNET" = 1 ] && [ -n "${NETID%%"|"*}" ] || { QMSG="QUIC: только при «своей стратегии для каждой сети» и понятной сети"; return 1; }
    st stage="проверяю QUIC"
    : > "$TMP/qips"
    for h in $QCTL $QYT; do ip=$(doh_ip "$h" 6); [ -n "$ip" ] && echo "$h $ip" >> "$TMP/qips"; done
    QIPS=$(doh_ip dl.google.com 6 3)
    # адрес не узнали — это сбой DoH, а не провал подделки
    for h in $QYT; do grep -q "^$h " "$TMP/qips" || QIPS=""; done
    [ -n "$QIPS" ] || { QMSG="QUIC: не узнал адреса сайтов — итог не меняю"; return 1; }
    QBY=1; quic_rules -I
    c=$(quic_try "$QCTL"); b=$(quic_try "$QYT")
    if [ "$c" -eq 0 ]; then
        quic_rules -D; QBY=0
        QMSG="QUIC: контрольные сайты молчат, это сеть или AdGuard — итог не меняю"
        event "$QMSG"
        return 1
    fi
    # приёмы QUIC стратегии сети
    _qs=$(sh "$MODDIR/service.sh" --zapret2-strategy "${NETID%%"|"*}" "${NETID#*"|"}" 2>/dev/null)
    if [ -z "$_qs" ] || ! zapret2_scan_quic_args "$_qs" "$Q" >/dev/null; then
        quic_rules -D; QBY=0
        QMSG="QUIC: у стратегии ${_qs:-сети} нет приёмов для QUIC — итог не меняю"
        return 1
    fi
    nq_up "z2q:$_qs"
    if ! kill -0 "$NQPID" 2>/dev/null; then
        NQPID=""; quic_rules -D; QBY=0
        QMSG="QUIC: nfqws не запустился ($(tail -n 1 "$TMP/nq.log" | cut -c1-80)) — итог не меняю"
        event "$QMSG"
        return 1
    fi
    s1=$(quic_try "$QYT"); quic_vid && v=1; s2=$(quic_try "$QYT"); g=$(quic_try www.google.com)
    kill "$NQPID" 2>/dev/null; wait "$NQPID" 2>/dev/null; NQPID=""
    quic_rules -D; QBY=0
    if [ "$(sh "$ZDIR/netid.sh" "$WAN" 2>/dev/null | head -1)" != "$NETID" ]; then
        QMSG="QUIC: сеть сменилась во время проверки — не запоминаю"
    elif [ "$g" -eq 0 ]; then
        # Google молчит и по TCP — волна или сбой. По TCP отвечает — его QUIC в этой
        # сети закрыт, подделка не помогла
        c=$("$QC" -s -k -o /dev/null -m 5 --interface "$WAN" -w '%{http_code}' https://www.google.com/generate_204 2>/dev/null)
        if [ "$c" = 204 ]; then
            quic_save 0
            QMSG="QUIC: к Google закрыт и с подделкой, остаётся закрытие"
        else
            QMSG="QUIC: Google молчит и по TCP, похоже на сбой или волну — итог не меняю"
        fi
    elif [ "$s1" -eq 3 ] && [ "$s2" -eq 3 ] && [ "$v" = 1 ]; then
        quic_save 1
        QMSG="QUIC: подделка проходит, без неё открывается $b из 3"
    else
        quic_save 0
        QMSG="QUIC: подделка не помогает (открыла $s1 и $s2 из 3, видео $([ "$v" = 1 ] && echo идёт || echo нет)), остаётся закрытие"
    fi
    event "$QMSG"
}

# Стратегия в таблице, истории и записи сети — «z2:<имя файла стратегии>» (zapret2/strategies).
# Файлы сетей и истории — у демона ZAPRET2_NETS_FILE/ZAPRET2_HIST_FILE
case "$(uname -m)" in aarch64|arm64) NQ2="$MODDIR/bin/nfqws2-arm64" ;; *) NQ2="$MODDIR/bin/nfqws2-arm" ;; esac
HIST2=/data/adb/vpn_tether_zapret2_hist
ZAPRET2_DIR="$MODDIR/zapret2"
Z2_RESERVED=""
if [ ! -f /data/adb/vpn_tether_z2_reserve ] && [ -r "$ZAPRET2_DIR/reserve.list" ]; then
    Z2_RESERVED=$(tr '\n' ' ' < "$ZAPRET2_DIR/reserve.list")
fi
# имя в подделке — как у демона (ZAPRET2_FAKE_SNI; zapret2_strat_load подставит)
ZAPRET2_FAKE_SNI=$(sh "$MODDIR/service.sh" --get ZAPRET2_FAKE_SNI 2>/dev/null)
# zapret2_scan_args (zapret2_strat_load, zapret2_fool) — та же сборка стратегии, что у демона (в файле только
# функции и переменные; имена с функциями сканера не совпадают)
. "$MODDIR/lib/zapret.sh"
# молчащие стойки YouTube этой сети — с малым окном, как у демона (YT_WSSIZE_RAMP; файл — его YT_RAMP_RUN,
# всегда с заглушкой 0.0.0.0/32); выключено или пусто — без него
if [ "$(sh "$MODDIR/service.sh" --get YT_WSSIZE_RAMP 2>/dev/null)" = 1 ] && \
   [ "$(sh "$MODDIR/service.sh" --get YT_DEAD_FAILFAST 2>/dev/null)" = 1 ] && \
   grep -qv '^0\.0\.0\.0/32$' /data/local/tmp/vpn_tether_ytramp.list 2>/dev/null; then
    SCAN_RAMP=/data/local/tmp/vpn_tether_ytramp.list
fi
# все стратегии nfqws2: первой — $1 (текущая сети), дальше по имени. Запасные (reserve.list) — мимо, кроме
# текущей: она контроль подбора, даже если её выбрали из запасных вручную
z2_allowed() { case " $Z2_RESERVED " in *" $1 "*) return 1 ;; *) return 0 ;; esac; }
z2_list() {
    { [ -n "$1" ] && echo "$1"; ls "$ZAPRET2_DIR/strategies" 2>/dev/null | sed -n 's/\.conf$//p' | awk -v reserve=" $Z2_RESERVED " 'NF && !index(reserve," " $0 " ")'; } | awk 'NF && !s[$0]++'
}
WAN=$(sed -n 's/^wan=//p' "$MODDIR/status" 2>/dev/null)
IPT="iptables -w 2"
TMP="$OUT.tmp"
EVENTS=/data/adb/vpn_tether_zapret_events
ZALT=/data/adb/vpn_tether_zapret_alt        # своя стратегия сайтов: ключ|название|сайт|z2:стратегия|дата
ZSKIP=/data/adb/vpn_tether_zapret_altskip   # не открылись ничем: ключ|сайт|epoch (сутки не проверяем)
# История подборов (WebUI, «последние 5 подборов»): ключ сети|epoch|стратегия nfqws2|открыла|сайтов|поломок|мс|не открылись
ZSCANH=/data/adb/vpn_tether_zscan_hist
ZAUTO=/data/adb/vpn_tether_zapret_auto.txt  # автосписок nfqws
case "$MODE" in quick|full|check|sites|quic|api) ;; *) echo "scan.sh: режим quick|full|check|sites|quic|api" >&2; exit 2 ;; esac

st() { # обновить файл состояния: st key=val ...
    local k
    for k in "$@"; do eval "S_${k%%=*}=\"\${k#*=}\""; done
    {
        echo "state=$S_state"; echo "mode=$MODE"; echo "done=$S_done"; echo "total=$S_total"
        echo "stage=$S_stage"; echo "msg=$S_msg"; echo "blocked=$S_blocked"; echo "started=$S_started"
    } > "$OUT.status.tmp" && mv -f "$OUT.status.tmp" "$OUT.status"
}

# итог последней проверки сторожа — для WebUI: "ЧЧ:ММ|текст"
wd_last() {
    printf '%s|%s\n' "$(date '+%H:%M')" "$*" > "$OUTB.wd"
}

# журнал сторожа/подбора: "дата|сеть|событие" (держим последние 300 строк)
event() {
    printf '%s|%s|%s\n' "$(date '+%Y-%m-%d %H:%M')" "${NETID#*"|"}" "$*" | tr -d '\r' >> "$EVENTS"
    [ "$(awk 'END {print NR}' "$EVENTS" 2>/dev/null)" -gt 400 ] && { tail -n 300 "$EVENTS" > "$EVENTS.tmp" && mv -f "$EVENTS.tmp" "$EVENTS"; }
    chmod 600 "$EVENTS" 2>/dev/null
}

# ядро без connbytes (zapret_caps демона): в очередь — все пакеты сканера,
# ответы — тоже все, но только его соединений (connmark), трафика мало
CB_OUT="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"   # как у демона (ZAPRET_CB_OUT)
CB_IN="-m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3"
grep -q '^cb=0' /data/local/tmp/vpn_tether_zcaps 2>/dev/null && { CB_OUT=""; CB_IN=""; }
# Соединения сканера — по биту connmark: его ставит RULE_MK в OUTPUT по владельцу (root и группа сканера), а
# в POSTROUTING и в цепочке обхода демона — только по этому биту. Владелец в POSTROUTING на части ядер
# совпадает со ВСЕМИ пакетами (17.11 MT6580, ядро 3.18: правило для uid 9999 — 2 из 2 пакетов, в OUTPUT — 0;
# демон это знает — zapret_caps own=0): правила сканера по uid 0 забирали на время проверки весь трафик
# телефона и раздачи — в очередь кандидата, а «мимо основного обхода» снимало обход со всех.
# Первые ответы сервера на запросы сканера — тоже в nfqws: без них не работают --wssize и autottl (3.6)
# Пакеты, которые шлёт сам nfqws2 подбора (группа 3998), — мимо очереди, как у демона: у них тот же connmark,
# что у запроса, а метка 0x40000000 бывает нулевой — пакет шёл бы в очередь второй раз. Только где проверка
# owner прошла (zapret_caps own=1): на старых ядрах owner в POSTROUTING совпадает со всем
SCAN_NQ_EXCL=""
grep -qx 'own=1' /data/local/tmp/vpn_tether_zcaps 2>/dev/null && SCAN_NQ_EXCL="-m owner ! --gid-owner 3998"
SCMARK=0x08000000
RULE_MK="-o $WAN -m owner $SCAN_OWN -j CONNMARK --set-xmark $SCMARK/$SCMARK"
RULE="-o $WAN -m connmark --mark $SCMARK/$SCMARK -p tcp --dport 443 $CB_OUT -m mark ! --mark 0x40000000/0x40000000 $SCAN_NQ_EXCL -j NFQUEUE --queue-num $Q --queue-bypass"
RULE_IN="-i $WAN -p tcp --sport 443 -m connmark --mark $SCMARK/$SCMARK $CB_IN -j NFQUEUE --queue-num $Q --queue-bypass"
# к стойкам малого окна — все исходящие пакеты (vt_wssize_ramp правит окно в каждом), без connbytes; первым
CHAIN_SCAN_RAMP="VPN_SCAN_RAMP"
RULE_RAMP="-o $WAN -m connmark --mark $SCMARK/$SCMARK -p tcp --dport 443 -m mark ! --mark 0x40000000/0x40000000 $SCAN_NQ_EXCL -j $CHAIN_SCAN_RAMP"
NQPID=""
BYPASS=0    # 1 = исключения сканера (nat OUTPUT, VPN_ZAPRET) поставлены нами
cleanup() {
    # проверка API: nfqws2 — сразу -9 и дождаться выхода, как в api_run
    if [ "$MODE" = api ] && [ -n "$NQPID" ]; then
        kill -9 "$NQPID" 2>/dev/null; wait "$NQPID" 2>/dev/null
    elif [ -n "$NQPID" ]; then kill "$NQPID" 2>/dev/null; fi
    $IPT -t mangle -D POSTROUTING $RULE 2>/dev/null
    $IPT -t mangle -D POSTROUTING $RULE_RAMP 2>/dev/null
    $IPT -t mangle -F "$CHAIN_SCAN_RAMP" 2>/dev/null; $IPT -t mangle -X "$CHAIN_SCAN_RAMP" 2>/dev/null
    $IPT -t mangle -D OUTPUT $RULE_MK 2>/dev/null
    $IPT -t mangle -D PREROUTING $RULE_IN 2>/dev/null
    [ "$QBY" = 1 ] && quic_rules -D
    # такие же ставят проверки WebUI (webctl.sh sitetest и др.): выход до
    # установки своих не должен снимать чужие
    if [ "$BYPASS" = 1 ]; then
        $IPT -t mangle -D VPN_ZAPRET -m connmark --mark $SCMARK/$SCMARK -j RETURN 2>/dev/null
        $IPT -t nat -D OUTPUT -m owner $SCAN_ALL -p tcp -j RETURN 2>/dev/null
    fi
    rm -rf "$TMP"
    rm -f "$OUTB.pid"
}
on_exit() {
    cleanup
    [ "$S_state" = "running" ] && st state=stopped msg="остановлено"
    [ "$MODE0" = check ] && [ "$S_state" != done ] && wd_last "не проверил: ${S_msg:-$S_state}"
    # проверка сайтов сорвалась (смена сети, VPN, нет адреса) — в журнал, и
    # метка демону: повторить через ~час, а не через ZAPRET_ALT_MIN
    if [ "$MODE0" = sites ] && [ "$S_state" != done ]; then
        event "сайты: не проверил — ${S_msg:-$S_state}"
        : > "$OUT.sitesfail"
    fi
}
# уже идёт другой scan.sh (демон и WebUI в один такт): общие $TMP, очередь
# и pid-файл — второй испортил бы первому данные и удалил его pid
_p=$(cat "$OUTB.pid" 2>/dev/null)
if [ -n "$_p" ] && [ "$_p" != "$$" ] && kill -0 "$_p" 2>/dev/null; then
    case "$(cat "/proc/$_p/cmdline" 2>/dev/null | tr '\0' ' ')" in *zapret/scan.sh*) exit 0 ;; esac
fi
trap on_exit EXIT
trap 'exit 0' INT TERM

echo $$ > "$OUTB.pid"
# идёт регистрация WARP (warp/warp.sh gen) — подождать. После pid: пока ждём,
# демон и WebUI видят «подбор идёт» и второй scan.sh не запустят. Замок старше
# 3 мин — от убитого процесса (gen обновляет его на каждом конфиге)
# Ждём, пока замок свежий (до 5 мин): gen 5 бывает дольше 2 мин, а после
# прежних 90 с подбор шёл при живой очереди gen — базовая проверка через
# его nfqws, закрытые сайты «открыты без обхода» (ревью PR #20). Не дождались — отказ
_i=0; while [ -n "$(find /data/local/tmp/vpn_tether_warpgen.lock -maxdepth 0 -mmin -3 2>/dev/null)" ] && [ $_i -lt 300 ]; do sleep 1; _i=$((_i + 1)); done
[ -z "$(find /data/local/tmp/vpn_tether_warpgen.lock -maxdepth 0 -mmin -3 2>/dev/null)" ] ||     { st state=error msg="идёт создание конфигов WARP — подбор отложен"; exit 1; }
# nfqws на нашей очереди от убитого (kill -9, OOM) прогона: иначе очередь
# занята, все прогоны «nfqws: …», и сирота портит HTTPS от root
for _p in $(pgrep -f "nfqws.*--qnum=$Q " 2>/dev/null); do kill -9 "$_p" 2>/dev/null; done
S_done=0; S_total=0; S_blocked=""; S_started=$(date +%H:%M:%S)
# проверка QUIC своей таблицы не даёт: оставляем таблицу прошлого подбора
if [ "$MODE" = quic ]; then
    S_blocked=$(sed -n 's/^blocked=//p' "$OUT.status" 2>/dev/null)
else
    : > "$OUT.results"
fi
st state=running stage="подготовка" msg=""

# Сторож вскоре после волны Google (метка от прошлого сторожа моложе 15 мин):
# не проверять и ничего не слать. В волну застревает почти всё видео, демон
# звал бы сторожа каждые 3 мин, и каждый раз — залп запросов к закрытым сайтам
if [ "$MODE" = check ] && wave_recent 15; then
    st state=done stage="готово" msg="недавно была волна Google — проверка отложена"
    exit 0
fi
# Подбор YouTube в волну выбрал бы случайную: 05.11 в 20:43 сайты то открывались, то
# нет, и проверенную стратегию сменила та, что проскочила. Метку ставит сторож
# Плановая проверка сайтов (демон, ZSCAN_AUTO) после волны — час не трогаем: сотни запросов к закрытым
# именам на только что оштрафованном адресе (на Wi-Fi его не сменить). Из WebUI — по просьбе, без паузы
if [ "$MODE" = sites ] && [ "$ZSCAN_AUTO" = 1 ] && wave_recent 60; then
    st state=error msg="недавно была волна Google — проверку сайтов отложил"
    exit 0
fi
[ -n "$WAN" ] || { st state=error msg="модуль ещё не видел сеть оператора"; exit 1; }
ip -4 addr show "$WAN" 2>/dev/null | grep -q "inet " || { st state=error msg="у $WAN нет адреса — сеть только что сменилась? Повторите через полминуты"; exit 1; }
[ -x "$NQ2" ] && [ -f "$MODDIR/zapret2/lua/zapret-lib.lua" ] || { st state=error msg="нет nfqws2 или его Lua"; exit 1; }
mkdir -p "$TMP"
# Сеть, в которой подбираем: лучшая стратегия запоминается для неё
NETID=$(sh "$ZDIR/netid.sh" "$WAN" 2>/dev/null | head -1)
PERNET=$(sh "$MODDIR/service.sh" --get ZAPRET_PER_NET 2>/dev/null)
AUTOPICK=$(sh "$MODDIR/service.sh" --get ZAPRET_AUTOPICK 2>/dev/null)   # 0: только показывать, не запоминать
if [ "$MODE" = sites ]; then
    [ "$PERNET" = 1 ] && [ -n "${NETID%%"|"*}" ] || { st state=error msg="своя стратегия сайтов — только при «своей стратегии для каждой сети» и понятной сети"; exit 1; }
    if [ -z "$SITES_ARG" ]; then
        # сайты из списков zapret и уже закреплённые; без YouTube (у него
        # свой профиль), исключений и не открывшихся ничем за последние сутки
        # и без Google (list-noauto, 3.20.2): ему обход сам не назначает
        sed 's/#.*//' "$ZDIR/list-youtube.txt" "$ZDIR/list-exclude.txt" "$ZDIR/list-noauto.txt" 2>/dev/null | tr -d ' \r' | grep . > "$TMP/xl"
        cat "$ZSKIP" 2>/dev/null > "$TMP/skip"
        {
            cat "$ZDIR/list-default.txt" /data/adb/vpn_tether_zapret.txt /data/adb/vpn_tether_zapret_auto.txt 2>/dev/null
            [ -f "$ZALT" ] && K="${NETID%%"|"*}" awk -F'|' '$1 == ENVIRON["K"] { print $3 }' "$ZALT"
        } | tr 'A-Z' 'a-z' | sed 's/#.*//; s/^[*.]*//' | tr -d ' \r' | grep -E '^[a-z0-9.-]+\.[a-z0-9-]+$' | \
            K="${NETID%%"|"*}" N=$(date +%s) awk -F'|' '
                FILENAME == ARGV[1] { x[$1] = 1; next }
                FILENAME == ARGV[2] { if ($1 == ENVIRON["K"] && $3 + 72000 > ENVIRON["N"]) sk[$2] = 1; next }
                { h = $1; if ((h in seen) || (h in sk)) next; d = h
                  while (1) { if (d in x) next; i = index(d, "."); if (!i) break; d = substr(d, i + 1) }
                  seen[h] = 1; print h }' "$TMP/xl" "$TMP/skip" - | head -n 400 > "$TMP/sites"
        SITES="$(tr '\n' ' ' < "$TMP/sites")$SITES"
    fi
fi

# мимо AdGuard; основной zapret не трогает запросы сканера (по биту connmark — его ставит RULE_MK, с этого места)
if [ "$MODE" = api ]; then
    [ -x "$QC" ] && grep -q "^Gid:[[:space:]]*$SCAN_GID[[:space:]]" /proc/self/status || { st state=error msg="нужны curl модуля и группа сканера"; exit 1; }
    case "$SITES_ARG" in ''|*[!A-Za-z0-9_-]*) st state=error msg="неверное имя стратегии"; exit 1 ;; esac
    [ -s "$ZAPRET2_DIR/strategies/$SITES_ARG.conf" ] || { st state=error msg="нет файла стратегии"; exit 1; }
fi
BYPASS=1
$IPT -t nat -I OUTPUT 1 -m owner $SCAN_ALL -p tcp -j RETURN
$IPT -t mangle -I OUTPUT 1 $RULE_MK 2>/dev/null
$IPT -t mangle -I VPN_ZAPRET 1 -m connmark --mark $SCMARK/$SCMARK -j RETURN 2>/dev/null

if [ "$MODE" = api ]; then
    . "$ZDIR/yt-api.sh"
    api_check
    exit $?
fi

if [ "$MODE" = quic ]; then
    quic_check
    st state=done stage="готово" msg="$QMSG"
    exit 0
fi

# Свой видеосервер YouTube в набор (идея zapretgui, blockcheck): YOTA режет
# ClientHello с именем *.googlevideo.com (25.10), а в наборе только сайт и
# картинки — стратегия YouTube подбиралась без видео. redirector по HTTP
# отвечает «IP => узел» (tzfraa-cd), имя узла посимвольно переводится в
# rr1---sn-….googlevideo.com. Только подбор и только если в наборе YouTube.
# Берём, только если узел отвечает с чужим именем (www.google.com): тогда его
# молчание с родным — фильтр по имени. 29.10 узел оказался 173.194.1.6 —
# мёртвый на пути YOTA и с чужим именем (3.20.1), открыть его нечем.
if [ "$MODE" = quick ] || [ "$MODE" = full ]; then
    case " $SITES " in
        *googlevideo.com*) ;;
        *youtube.com*|*ytimg.com*)
            # до 13 с (4 + 5 + 4) — видно в WebUI, а не «подготовка»
            st stage="ищу видеосервер YouTube"
            # имя не пустое: строка «=>» без имени не заслоняет следующую
            _gv=$(curl -s -m 4 --interface "$WAN" "http://redirector.googlevideo.com/report_mapping?di=no" 2>/dev/null | \
                sed -n 's/.*=> *\([a-z0-9-][a-z0-9-]*\).*/\1/p' | head -n 1)
            case "$_gv" in
                ''|*[!uzpkfa50vqlgb61wrmhc72xsnid83ytoje94-]*) ;;
                *)
                    _gh="rr1---sn-$(echo "$_gv" | tr 'uzpkfa50vqlgb61wrmhc72xsnid83ytoje94' '0123456789abcdefghijklmnopqrstuvwxyz').googlevideo.com"
                    _gi=$(doh_ip "$_gh" 5)
                    _gc=""
                    [ -n "$_gi" ] && _gc=$(curl -s -k -o /dev/null -m 4 --interface "$WAN" --connect-to "www.google.com:443:$_gi:443" \
                        -w '%{http_code}' https://www.google.com/generate_204 2>/dev/null)
                    if [ -n "$_gc" ] && [ "$_gc" != 000 ]; then SITES="$SITES $_gh"; fi ;;
            esac ;;
    esac
fi

# --- адреса: DoH (обычный DNS мимо VPN оператор может подменить)
st stage="узнаю адреса"
: > "$TMP/ips"
# по 16 сразу: в режиме sites сайтов сотни
# не узнали с первого раза (телефон под нагрузкой, 22.10 после загрузки
# узнались 56 из ~210) — второй заход по оставшимся, по 8 и с запасом времени
# Проверка сайтов — адрес как у браузера (31.10): DNS телефона завёрнут в
# dnsproxy модуля (DoH, Meta через ECS), а 1.1.1.1 отдаёт другое: Instagram —
# 157.240.205.174, закрытый по IP (TCP молчит), браузеру — 57.144.74.34 (301),
# и Meta раз в сутки «не открывалась ничем». Только пока DNS телефона через DoH
# модуля (не оператор, не VPN). Адрес — из строки PING (getaddrinfo; формат у
# iputils и busybox один); пусто или 0.x/127.x/частный (AdGuard глушит
# телеметрию) — как раньше, через 1.1.1.1. Подбор и сторож — по-прежнему 1.1.1.1
SYSDNS=0
[ "$MODE" = sites ] && grep -q '^phone_dns=1' "$MODDIR/status" 2>/dev/null && \
    grep -q '^dns_degraded=0' "$MODDIR/status" 2>/dev/null && SYSDNS=1
# хук DNS телефона пропускает весь uid 0 мимо dnsproxy (DNSPROXY_SU_G=0 и обычный DNS по имени,
# или так до 09.11) — у ping (root) был бы DNS оператора, а не как у браузера. Только правило
# целиком: «-d адрес … --uid-owner 0 -j RETURN» (мимо — лишь серверы самого dnsproxy) не мешает
[ "$SYSDNS" = 1 ] && $IPT -t nat -S VPN_PHONE_DNS 2>/dev/null | grep -qx -- '-A VPN_PHONE_DNS -m owner --uid-owner 0 -j RETURN' && SYSDNS=0
resolve() { # resolve ПАРАЛЛЕЛЬНО ТАЙМАУТ
    local n=0 pids="" h
    for h in $SITES; do
        [ -s "$TMP/a.$h" ] && continue
        (
            ip=""
            [ "$SYSDNS" = 1 ] && ip=$(ping -c 1 -W 1 "$h" 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p')
            case "$ip" in 0.*|127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|169.254.*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) ip="" ;; esac
            [ -n "$ip" ] || ip=$(doh_ip "$h" "$2")
            [ -n "$ip" ] && echo "$h $ip" > "$TMP/a.$h"
        ) &
        pids="$pids $!"; n=$((n + 1))
        [ $((n % $1)) -eq 0 ] && { wait $pids; pids=""; }
    done
    [ -n "$pids" ] && wait $pids
}
resolve 16 6
resolve 8 10
for h in $SITES; do cat "$TMP/a.$h" 2>/dev/null; done | awk '!s[$1]++' > "$TMP/ips"
rm -f "$TMP"/a.*
[ -s "$TMP/ips" ] || { st state=error msg="не удалось узнать адреса сайтов"; exit 1; }
NS=$(wc -l < "$TMP/ips")

# Большой ClientHello (постквантовый ключ, 2 TCP-сегмента) — как у Chrome и
# AdGuard. 21.10 стратегия открывала 10/10 обычным curl и пропускала половину
# таких. Сайт засчитывается, только если открылся обоими. Не умеет curl —
# проверяем только обычным.
BIG=""
# Kyber — системный curl (BoringSSL), MLKEM — свой из модуля (OpenSSL). P-256 и P-384 — как у браузера: без них
# сервер, который умеет только P-256 (dailymotion) или TLS 1.2 с сертификатом ECDSA P-256 (psiphon, thebell и др.
# за Cloudflare), рвал рукопожатие и через WARP — 13.12 проверка сайтов на YOTA записывала их «ничем не открылись»
# (с P-256 — 9 из 9; ClientHello по-прежнему в 2 сегмента)
for g in X25519Kyber768Draft00:X25519:P-256:P-384 X25519MLKEM768:X25519:P-256:P-384; do
    curl -s -o /dev/null -m 6 --curves "$g" --interface "$WAN" --capath "$CA" https://ya.ru/ 2>/dev/null && { BIG="$g"; break; }
done

# test_sites -> "ok_count avg_ms" и $TMP/res (h ok|rc)
TPAR=16; [ "$MODE" = sites ] && TPAR=4
test_sites() {
    local pids="" n=0 h ip v _try
    rm -f "$TMP"/r.* "$TMP"/b.*
    while read -r h ip; do
        site_one "$h" "$ip"
        # по 16 сайтов сразу; проверка сайтов (сотни) — по 4: залп ~400
        # ClientHello к закрытым именам за минуту, похоже, провоцирует ТСПУ
        # резать абоненту всё на минуты (31.10 14:21: «закрыто 198 из 202»)
        n=$((n + 1))
        [ $((n % TPAR)) -eq 0 ] && { wait $pids; pids=""; }
    done < "$TMP/ips"
    # ждём только свои curl: голый wait ждал бы и nfqws (он тоже наш потомок)
    [ -n "$pids" ] && wait $pids
    site_big
    # стратегия с circular (v6_long) меняет приём сайта после срыва, и в жизни сайт открывается со 2-й–3-й
    # попытки: одна попытка мерила бы только первый приём. 27.12 строгий Wi-Fi Дом.ру: discord, x.com, rutracker,
    # linkedin, cloudflare-dns — первой попыткой нет, с 3-й все 0,13–0,25 с. Не открывшимся — ещё две тем же nfqws2
    if [ "$NQ_CIRC" = 1 ] && [ -n "$NQPID" ] && kill -0 "$NQPID" 2>/dev/null; then
        for _try in 2 3; do
            pids=""; n=0
            while read -r h ip; do
                v=""; read -r v _ < "$TMP/r.$h" 2>/dev/null
                [ "$v" = ok ] && continue
                rm -f "$TMP/r.$h" "$TMP/b.$h"
                site_one "$h" "$ip"
                n=$((n + 1))
                [ $((n % TPAR)) -eq 0 ] && { wait $pids; pids=""; }
            done < "$TMP/ips"
            [ -n "$pids" ] && wait $pids
            [ "$n" = 0 ] && break
            site_big
        done
    fi
}
# один сайт (в фоне, pid — в pids вызывающего): $TMP/r.$h — «ok время» или «x<rc> 0», $TMP/b.$h — большим ClientHello
site_one() {
    local h="$1" ip="$2"
        (
            r=$(curl -s -o /dev/null -m 6 --interface "$WAN" --capath "$CA" --resolve "$h:443:$ip" \
                -w '%{http_code} %{time_total} %{time_appconnect}' "https://$h/" 2>/dev/null)
            rc=$?
            set -- $r
            # TLS прошёл, а страница за 6 с не пришла — запоминаем, у кого (slow_drop)
            [ "$rc" = 28 ] && [ "$1" = 000 ] && [ -n "$RS_A" ] && case "$3" in ''|0|0[.,]000*) ;; *) echo "$h $RS_A" >> "$TMP/tlsok" ;; esac
            # успех = пришёл HTTP-ответ. ТСПУ режет на рукопожатии; если ответ
            # пришёл, а тело не успело докачаться (медленный канал, rc=28) —
            # блокировку обошли, это не провал стратегии
            if [ -n "$1" ] && [ "$1" != "000" ]; then echo "ok $2" > "$TMP/r.$h"; else echo "x$rc 0" > "$TMP/r.$h"; fi
        ) &
        pids="$pids $!"
        if [ -n "$BIG" ]; then
            (
                c=$(curl -s -o /dev/null -m 6 --curves "$BIG" --interface "$WAN" --capath "$CA" --resolve "$h:443:$ip" \
                    -w '%{http_code}' "https://$h/" 2>/dev/null)
                rc=$?
                if [ -n "$c" ] && [ "$c" != "000" ]; then echo ok > "$TMP/b.$h"; else echo "xb$rc" > "$TMP/b.$h"; fi
            ) &
            pids="$pids $!"
        fi
}
# большой ClientHello не прошёл — сайт не открыт (только у тех, что открылись обычным: r.$h — ok)
site_big() {
    local h ip v r
    [ -n "$BIG" ] || return 0
    while read -r h ip; do
        r=""; read -r r _ < "$TMP/r.$h" 2>/dev/null
        [ "$r" = ok ] || continue
        v=""; read -r v _ < "$TMP/b.$h" 2>/dev/null
        [ "$v" = ok ] || echo "${v:-xb} 0" > "$TMP/r.$h"
    done < "$TMP/ips"
}

# Белый список оператора: свои сайты открыты, всё зарубежное закрыто по адресу — стратегия
# ни при чём. 11.11 (YOTA, с 18:43): ya.ru отвечал, поэтому «связь есть», и сторож трижды
# перезапускал обход с новыми «своими стратегиями сайтов», а проверка сайтов раздала их 17.
# Признак — порт 80 (его ТСПУ обычным сайтам не закрывает) у трёх чужих сетей молчит или
# отбит, а ya.ru по нему отвечает. Отказ бывает мгновенный (RST) и молчанием — и то и то 000.
# $1 — уже полученный код http://www.google.com/generate_204 (на молчащем адресе лишний
# запрос — 4 с)
wl_closed() {
    [ "$1" = 000 ] || return 1
    for _u in http://www.cloudflare.com/ http://github.com/; do
        [ "$(curl -s -o /dev/null -m 4 --interface "$WAN" -w '%{http_code}' "$_u" 2>/dev/null)" = 000 ] || return 1
    done
    _c=$(curl -s -o /dev/null -m 4 --interface "$WAN" -w '%{http_code}' http://ya.ru/ 2>/dev/null)
    [ -n "$_c" ] && [ "$_c" != 000 ]
}

# Волна посреди проверки или подбора: после прогона, где что-то не открылось, — Google напрямую
# (nfqws сканера уже остановлен, исключения сканера стоят). HTTPS молчит, HTTP отвечает — волна ТСПУ:
# дальше каждый кандидат — снова закрытые имена в открытом виде (волну их залп и запускает: 06.11
# прямые запросы 3 из 3; 16.11 Дом.ру — волна сразу после быстрого подбора, YOTA — после прямых
# запросов 1 из 2, после того же через обход 0 из 3), а итог в волну — мусор (16.11 15:38 «своя
# стратегия у 32»). Останавливаемся, ничего не запоминаем, метка .wave — сторож 15 мин не проверяет
wave_mid() {
    _w443=$(curl -s -o /dev/null -m 5 --interface "$WAN" --capath "$CA" -w '%{http_code}' https://www.google.com/generate_204 2>/dev/null)
    [ "$_w443" = 000 ] || return 0
    _w80=$(curl -s -o /dev/null -m 5 --interface "$WAN" -w '%{http_code}' http://www.google.com/generate_204 2>/dev/null)
    [ "$_w80" = 204 ] || return 0
    # второй запрос по HTTPS: 13.12 вечером после волны Google напрямую мигал (~1 попытка из 15 висела 5 с) — одна
    # неудача останавливала подбор и ставила «Волну» в WebUI на 30 мин, а через минуту следующий подбор открывал Google.
    # После HTTP, не сразу: открытое имя напрямую — лишний раз только когда HTTP подтвердил, что связь есть (06.11 такие
    # прямые запросы волну и запускали)
    sleep 3
    _w443=$(curl -s -o /dev/null -m 5 --interface "$WAN" --capath "$CA" -w '%{http_code}' https://www.google.com/generate_204 2>/dev/null)
    [ "$_w443" = 000 ] || return 0
    wave_mark
    # волна на повторе (_RERUN): новая строка ещё не встала на место прежней — вон, иначе в таблице две (ревью 03.12)
    [ -n "$_RERUN" ] && sed -i '$d' "$OUT.results" 2>/dev/null
    case "$MODE0" in check) _wl="автопроверка" ;; sites) _wl="сайты" ;; *) _wl="подбор" ;; esac
    event "$_wl: Google по HTTPS замолчал посреди проверки (по HTTP отвечает) — волна ТСПУ: остановился, ничего не запоминаю"
    [ "$MODE0" = check ] && wd_last "волна посреди проверки, отложил"
    # проверка сайтов — не «готово»: метка демону повторить через ~час (on_exit), а не через сутки
    st state="$([ "$MODE0" = sites ] && echo error || echo done)" stage="готово" msg="волна Google посреди проверки — остановился, ничего не запомнил"
    exit 0
}

# --- исходное состояние: что вообще заблокировано
st stage="проверяю, что заблокировано"
# Напрямую только контрольные, остальные считаем закрытыми (кроме заданных вручную).
# 06.11 на YOTA прямые запросы к закрытым именам запускали волну Google через минуту на
# адресах 188.162.5 и .12 (3 из 3, держится до смены адреса), без них 0 из 3. Автопроверка
# слала такие каждые 15 мин. Без прямого ответа сайт не сравнить: «ломает» видно только на контрольных
: > "$TMP/ips.rest"
if [ -z "$SITES_ARG" ]; then
    L=" ya.ru www.google.com " awk -v rest="$TMP/ips.rest" \
        'index(ENVIRON["L"], " " $1 " ") { print; next } { print > rest }' "$TMP/ips" > "$TMP/ips.dir" && \
        mv -f "$TMP/ips.dir" "$TMP/ips"
fi
test_sites
BASE_OK=""; BLOCKED=""
while read -r h ip; do
    # нет файла — не брать v от прошлого сайта
    v=""; read -r v _ < "$TMP/r.$h" 2>/dev/null
    if [ "$v" = ok ]; then BASE_OK="$BASE_OK $h"; else BLOCKED="$BLOCKED $h"; fi
done < "$TMP/ips"
while read -r h ip; do BLOCKED="$BLOCKED $h"; done < "$TMP/ips.rest"
cat "$TMP/ips.rest" >> "$TMP/ips"
st blocked="$(echo $BLOCKED)"
# Плановая проверка сайтов: адресов узнали < 60% — телефон/сеть не успевали (22.10 19:57:
# 56 из ~210), итог был бы мусором. Контрольный не открылся — связь или волна: сайты
# напрасно получили бы отметку «ничем». Ничего не пишем, демон повторит через ~час.
if [ "$MODE" = sites ] && [ -z "$SITES_ARG" ]; then
    _req=$(echo $SITES | wc -w); _got=$(wc -l < "$TMP/ips")
    _cb=0
    case " $BASE_OK " in *" ya.ru "*) ;; *) _cb=1 ;; esac
    # Google молчит: по HTTP отвечает — волна, откладываем; нет — закрыт в этой сети, не повод
    _g80s=""
    case " $BASE_OK " in *" www.google.com "*) ;; *)
        _g80s=$(curl -s -o /dev/null -m 5 --interface "$WAN" -w '%{http_code}' http://www.google.com/generate_204 2>/dev/null)
        [ "$_g80s" = 204 ] && _cb=1 ;;
    esac
    if [ $((_got * 10)) -lt $((_req * 6)) ] || [ "$_cb" = 1 ]; then
        st state=error msg="сеть не готова (адресов $_got из $_req, открылись контрольные:$BASE_OK) — повторю позже"
        exit 1
    fi
    # Google закрыт и по HTTP — это может быть белый список: сайты получили бы чужие стратегии
    if wl_closed "$_g80s"; then
        st state=error msg="оператор открывает только свои сайты (белые списки) — проверку сайтов отложил"
        exit 1
    fi
fi
[ -n "$BASE_OK" ] || { st state=error msg="через $WAN не открылся ни один сайт, даже без блокировок — нет интернета или сеть сменилась"; exit 1; }
if [ -z "$BLOCKED" ]; then
    [ "$MODE" = check ] && wd_last "ничего не заблокировано"
    st state=done stage="готово" msg="ни один сайт из набора не заблокирован — подбирать нечего"
    exit 0
fi

# основной zapret на запросы сканера не влияет и с ним: правило сканера стоит
# в POSTROUTING первым, вердикт NFQUEUE завершает обход mangle
$IPT -t mangle -I POSTROUTING 1 $RULE || { st state=error msg="не удалось поставить исходящее правило очереди"; exit 1; }
$IPT -t mangle -I PREROUTING 1 $RULE_IN 2>/dev/null
if [ -n "$SCAN_RAMP" ]; then
    $IPT -t mangle -N "$CHAIN_SCAN_RAMP" 2>/dev/null
    $IPT -t mangle -F "$CHAIN_SCAN_RAMP" 2>/dev/null
    for n in $(grep -v '^0\.0\.0\.0/32$' "$SCAN_RAMP" 2>/dev/null); do
        case "$n" in *[!0-9./]*|'') continue ;; esac
        $IPT -t mangle -A "$CHAIN_SCAN_RAMP" -d "$n" -j NFQUEUE --queue-num $Q --queue-bypass 2>/dev/null
    done
    $IPT -t mangle -I POSTROUTING 1 $RULE_RAMP 2>/dev/null
fi

RS_A=""; _RERUN=""; _NF=""; rm -f "$TMP/tlsok"
# run_strat "z2:<стратегия>" "этап" -> строка в results
run_strat() {
    local a="$1" stage="$2" ok=0 brk=0 sum=0 det="" v t
    RS_A="$a"
    nq_up "$a"
    if ! kill -0 "$NQPID" 2>/dev/null; then
        NQPID=""
        # итоги прошлого прогона не должны сойти за итоги этого (opened/failed)
        rm -f "$TMP"/r.* "$TMP"/b.*
        echo "0|$NS|0|0|$a|$stage|nfqws: $(tail -n 1 "$TMP/nq.log" | tr '|' ' ' | cut -c1-80)" >> "$OUT.results"
        return
    fi
    test_sites
    kill "$NQPID" 2>/dev/null; wait "$NQPID" 2>/dev/null; NQPID=""
    local ysum=0 yn=0 dsum=0 dn=0
    while read -r h ip; do
        v=""; t=""; read -r v t < "$TMP/r.$h" 2>/dev/null
        if [ "$v" = ok ]; then
            ok=$((ok + 1))
            sum=$(awk -v s="$sum" -v t="$t" 'BEGIN { printf "%d", s + t * 1000 }')
            case "$h" in *youtube*|*ytimg*|*ggpht*|*googlevideo*)
                yn=$((yn + 1)); ysum=$(awk -v s="$ysum" -v t="$t" 'BEGIN { printf "%d", s + t * 1000 }') ;;
            *discord*|*dis.gd*)
                dn=$((dn + 1)); dsum=$(awk -v s="$dsum" -v t="$t" 'BEGIN { printf "%d", s + t * 1000 }') ;;
            esac
        else
            case " $BASE_OK " in *" $h "*) brk=$((brk + 1)) ;; esac
            det="$det ${h#www.}:$v"
        fi
    done < "$TMP/ips"
    [ "$ok" -gt 0 ] && sum=$((sum / ok))
    [ "$yn" -gt 0 ] && ysum=$((ysum / yn))
    [ "$dn" -gt 0 ] && dsum=$((dsum / dn))
    # 8-е и 9-е поля — среднее время только YouTube и Discord (top_grp)
    echo "$ok|$NS|$brk|$sum|$a|$stage|${det# }|$ysum|$dsum" >> "$OUT.results"
    S_done=$((S_done + 1))
    st done=$S_done
    # что-то не открылось — не началась ли волна (выход без записи)
    [ "$ok" -lt "$NS" ] && wave_mid
    [ "$ok" -lt "$NS" ] && net_fail "$a" "$stage"
    return 0
}

# Стратегия потеряла два и больше сайта, которые в этом же подборе уже открывались, — она или сеть? Их пробует та, что открыла:
# не открывает и она — сеть. Ждём, пока откроет (6 раз по 30 с), и меряем стратегию заново; не дождались — выход без записи.
# 27.12 03:17 YOTA: ~2 мин discord, x.com и linkedin не открывал никто — 11 прогонов подряд 4–5 из 11, через 40 мин те же
# стратегии 11 из 12. У сторожа — только когда он сам ищет замену (28.12): проверка текущей и прежних идёт с MODE=check, там свой повтор
net_fail() {   # стратегия этап
    local ref lost nl n=0 _sg="$S_stage" _ok h ip v
    case "$MODE" in quick|full) ;; *) return 0 ;; esac
    [ -z "$_RERUN" ] && [ -z "$_NF" ] || return 0
    # опорная — лучшая из прежних строк (при равных — последняя): "стратегия|потерянные сайты"
    ref=$(awk -F'|' '{ l[NR] = $0 } END {
        for (i = 1; i < NR; i++) { split(l[i], f, "|"); if (f[7] !~ /^nfqws: / && f[1] + 0 > 0 && f[1] + 0 >= m) { m = f[1] + 0; b = i } }
        if (!b) exit
        split(l[b], f, "|"); split(l[NR], c, "|")
        k = split(f[7], d, " "); for (i = 1; i <= k; i++) { sub(/:.*/, "", d[i]); g[d[i]] = 1 }
        k = split(c[7], d, " "); for (i = 1; i <= k; i++) { sub(/:.*/, "", d[i]); if (!(d[i] in g)) o = o " " d[i] }
        print f[5] "|" o }' "$OUT.results")
    lost="${ref#*"|"}"; ref="${ref%%"|"*}"
    nl=$(echo $lost | wc -w); nl=$((nl))
    [ -n "$ref" ] && [ "$nl" -ge 2 ] || return 0
    cp -f "$TMP/ips" "$TMP/ips.nf"
    L=" $(echo $lost) " awk '{ h = $1; sub(/^www\./, "", h) } index(ENVIRON["L"], " " h " ")' "$TMP/ips.nf" > "$TMP/ips"
    while :; do
        _ok=0; RS_A=""; nq_up "$ref"
        if kill -0 "$NQPID" 2>/dev/null; then
            test_sites
            while read -r h ip; do v=""; read -r v _ < "$TMP/r.$h" 2>/dev/null; [ "$v" = ok ] && _ok=$((_ok + 1)); done < "$TMP/ips"
            kill "$NQPID" 2>/dev/null; wait "$NQPID" 2>/dev/null
        else
            _ok=$nl   # не запустилась — судить не по чему
        fi
        NQPID=""
        [ $((_ok * 2)) -ge "$nl" ] && break
        n=$((n + 1)); [ "$n" -gt 6 ] && break
        st stage="сеть не пускает открывавшиеся сайты, жду ($n из 6)"
        sleep 30 & wait $!   # в фоне: «Стоп» (TERM) прерывает wait сразу, а обычный sleep — только досидев
    done
    mv -f "$TMP/ips.nf" "$TMP/ips"
    [ "$n" = 0 ] && return 0
    sed -i '$d' "$OUT.results"
    if [ "$n" -gt 6 ]; then
        event "подбор: перестали открываться все стратегии ($(echo $lost)) — дело в сети: остановился, ничего не запоминаю"
        [ "$MODE0" = check ] && wd_last "сеть перестала пускать сайты, отложил"
        st state=done stage="готово" msg="сеть перестала пускать сайты, которые только что открывались, — подбор остановлен, повторите позже"
        exit 0
    fi
    event "подбор: сеть на время перестала пускать $(echo $lost) — подождал и повторил ${1#z2:}"
    S_done=$((S_done - 1)); st stage="$_sg" done=$S_done
    _NF=1; run_strat "$1" "$2"; _NF=""
}

# Сайт, который не открыла ни одна стратегия, а TLS с ним прошёл у трёх и больше, — отвечает плохо сам сайт (27.12 rutracker: TLS
# 0,35 с, страница через 20–29 с, ошибка Cloudflare 525) или его морозят при любой: на выбор не влияет, из таблицы его убираем
slow_drop() {
    local d="" h ip s
    [ -s "$TMP/tlsok" ] || return 0
    while read -r h ip; do
        case " $BLOCKED " in *" $h "*) ;; *) continue ;; esac
        [ "$(awk -v h="$h" '$1 == h && !s[$2]++ { n++ } END { print n + 0 }' "$TMP/tlsok")" -ge 3 ] || continue
        s="${h#www.}"
        # открыла хоть одна — остаётся
        H="$s" awk -F'|' '$7 !~ /^nfqws: / && index(" " $7, " " ENVIRON["H"] ":") == 0 { f = 1 } END { exit !f }' "$OUT.results" && continue
        d="$d $h"
    done < "$TMP/ips"
    [ -n "$d" ] || return 0
    [ "$(echo $d | wc -w)" -lt "$(echo $BLOCKED | wc -w)" ] || return 0   # тормозят все — сравнивать было бы не на чем
    D=" $d " awk '!index(ENVIRON["D"], " " $1 " ")' "$TMP/ips" > "$TMP/ips2" && mv -f "$TMP/ips2" "$TMP/ips"
    s=""; for h in $BLOCKED; do case " $d " in *" $h "*) ;; *) s="$s $h" ;; esac; done
    BLOCKED="$s"; NS=$(wc -l < "$TMP/ips"); NS=$((NS))
    D="$d" awk -F'|' -v OFS='|' -v ns="$NS" 'BEGIN { k = split(ENVIRON["D"], x, " "); for (i = 1; i <= k; i++) { sub(/^www\./, "", x[i]); g[x[i]] = 1 } }
        { $2 = ns; if ($7 !~ /^nfqws: /) { k = split($7, p, " "); o = ""; for (i = 1; i <= k; i++) { h = p[i]; sub(/:.*/, "", h); if (!(h in g)) o = o (o == "" ? "" : " ") p[i] }; $7 = o } print }' \
        "$OUT.results" > "$TMP/res3" && mv -f "$TMP/res3" "$OUT.results"
    st blocked="$(echo $BLOCKED)"
    event "подбор: $(echo $d) — TLS проходит, страница не приходит ни у одной стратегии: медленный сам сайт, в оценку не беру"
}

# лучшие N стратегий из results (не ломают, больше ok, быстрее), фильтр по этапу
best() { # best N [этап]
    grep "|${2:-}" "$OUT.results" | awk -F'|' '$3 == 0' | sort -t'|' -k1,1nr -k4,4n | head -n "$1" | cut -d'|' -f5
}

# Сайты YouTube и Discord в наборе
YT_RE='youtube|ytimg|ggpht|googlevideo'
DC_RE='discord|dis[.]gd'
NBY=$(echo $BLOCKED | tr ' ' '\n' | grep -cE "$YT_RE")
NBD=$(echo $BLOCKED | tr ' ' '\n' | grep -cE "$DC_RE")
# --- сайты со своей стратегией (3.6, идея byedpi --auto) ------------------
# Сайты из списков (или переданные), которых основная стратегия сети не
# открывает, получают другую: кандидаты — их прежние стратегии, история сети
# и набор проверенных; сайт закрепляется за первой, открывшей его дважды.
# Не больше 3 стратегий на сеть. Итог — ZALT (демон делает из него профили
# nfqws). Не открылся ничем — в ZSKIP на сутки (часто блок по IP).
if [ "$MODE" = "sites" ]; then
    KEY="${NETID%%"|"*}"
    # основная — стратегия сети, кандидаты — другие (ниже)
    CUR="z2:$(sh "$MODDIR/service.sh" --zapret2-strategy "$KEY" "${NETID#*"|"}" 2>/dev/null)"
    [ "$CUR" = z2: ] && CUR=""
    [ -n "$CUR" ] || { st state=error msg="не узнал стратегию сети"; exit 1; }
    cp -f "$TMP/ips" "$TMP/ips.all"
    use_ips() { # use_ips "h1 h2 ..." -> $TMP/ips, $NS
        L=" $1 " awk 'index(ENVIRON["L"], " " $1 " ")' "$TMP/ips.all" > "$TMP/ips"
        NS=$(wc -l < "$TMP/ips")
    }
    # по последнему test_sites: какие открылись (opened) / нет (failed)
    # нет файла (nfqws не запустился) — не открылся: read без файла оставлял
    # в v значение от прошлого сайта
    opened() { while read -r h ip; do v=""; read -r v _ < "$TMP/r.$h" 2>/dev/null; [ "$v" = ok ] && printf '%s ' "$h"; done < "$TMP/ips"; }
    failed() { while read -r h ip; do v=""; read -r v _ < "$TMP/r.$h" 2>/dev/null; [ "$v" = ok ] || printf '%s ' "$h"; done < "$TMP/ips"; }
    minus() { for _h in $1; do case " $2 " in *" $_h "*) ;; *) printf '%s ' "$_h" ;; esac; done; }
    # заблокированные без контрольных
    BL=$(minus "$BLOCKED" "ya.ru www.google.com")
    NB=$(echo $BL | wc -w)
    S_total=4
    st stage="сайты: основная стратегия ($NB заблокированных)"
    F=""
    if [ "$NB" -gt 0 ]; then
        use_ips "$BL"; run_strat "$CUR" "основная"; F=$(failed)
        # не открылся — ещё раз: случайный тайм-аут не повод менять стратегию
        [ -n "$F" ] && { use_ips "$F"; run_strat "$CUR" "основная"; F=$(failed); }
    fi
    NF=$(echo $F | wc -w)
    # (только при плановой: сайты, переданные вручную, подбираем всегда)
    if [ -z "$SITES_ARG" ] && [ "$NB" -ge 3 ] && [ "$NF" -ge "$NB" ]; then
        event "сайты: основная стратегия не открыла ни одного из $NB — это поломка самой стратегии (её чинит автопроверка), сайты не трогаю"
        st state=done stage="готово" msg="основная стратегия не открыла ни одного заблокированного — её чинит автопроверка"
        exit 0
    fi
    : > "$TMP/assign"
    if [ -n "$F" ]; then
        # уже закреплённые за сайтами этой сети (и сетей с тем же названием — демон берёт
        # их записи, если своих нет), прежние стратегии этих сетей (история сторожа), затем
        # проверенные на YOTA первыми и остальные; без основной, из истории до 4, всего 8. Только те,
        # что демон сайтам даст (zapret2_site_tcp: без своих списков и нескольких профилей в TCP,
        # как z2r_rocket; подделки — не под тем же именем, что в основной, но другие)
        zapret2_strat_load "$ZAPRET2_DIR/strategies/${CUR#z2:}.conf"; MB="$Z2_BASE"
        KEYS=$(L="${NETID#*"|"}" K="$KEY" awk -F'|' 'ENVIRON["L"] != "" && $3 == ENVIRON["L"] && $1 != ENVIRON["K"] { printf "%s ", $1 } END { print ENVIRON["K"] }' /data/adb/vpn_tether_zapret2_nets 2>/dev/null)
        [ -n "$KEYS" ] || KEYS="$KEY"
        {
            [ -f "$ZALT" ] && L="${NETID#*"|"}" K="$KEY" awk -F'|' '$4 ~ /^z2:/ && ($1 == ENVIRON["K"] || (ENVIRON["L"] != "" && $2 == ENVIRON["L"])) { print $4 }' "$ZALT"
            KS=" $KEYS " awk -F'|' 'index(ENVIRON["KS"], " " $1 " ") && $2 != "" { l[++n] = $2 } END { for (i = n; i >= 1; i--) print "z2:" l[i] }' "$HIST2" 2>/dev/null
            echo @@
            for _s in vt_soft_crck hardcorp74 universal_v12 anti_throttle MartinBacker fake_tls_auto_alt3 $(z2_list ""); do echo "z2:$_s"; done
        } | C="$CUR" awk '$0 == "@@" || (NF && $0 != ENVIRON["C"] && !s[$0]++)' | {
            n=0; b=0
            while IFS= read -r _c; do
                [ "$_c" = @@ ] && { b=1; continue; }
                [ "$b" = 1 ] || [ "$n" -lt 4 ] || continue
                # запасные — мимо только среди новых (после @@): закреплённые за сайтами и прежние стратегии сети уже
                # проверены здесь. 13.12 в запасной ушли alt9/alt12 (Google в профиле API), а на YOTA ими открывались
                # Instagram, WhatsApp, Facebook — их профиль сайтов (ozon.ru, stun/onetrust) Google не содержит
                [ "$b" = 0 ] || z2_allowed "${_c#z2:}" || continue
                zapret2_site_tcp "${_c#z2:}" || continue
                [ -z "$(zapret2_blob_clash "$MB" "$Z2_BASE" "$Z2_SITE")" ] || continue
                echo "$_c"; n=$((n + 1)); [ "$n" -lt 8 ] || break
            done
        } > "$TMP/cands"
        Z2_SITE_RUN=1; UB=""
        S_total=$((S_done + $(wc -l < "$TMP/cands") * 2))
        NUSED=0
        while IFS= read -r a <&3; do
            [ -n "$F" ] || break
            [ "$NUSED" -lt 3 ] || break
            # подделка под тем же именем, что у уже закреплённой здесь стратегии, но другая —
            # демон эту стратегию пропустил бы (zapret2_alt_profiles)
            zapret2_site_tcp "${a#z2:}" || continue
            [ -z "$(zapret2_blob_clash "$MB$UB" "$Z2_BASE" "$Z2_SITE")" ] || continue
            _ub="$Z2_BASE"
            st stage="сайты: подбираю для $(echo $F | wc -w)"
            use_ips "$F"; run_strat "$a" "сайты"; O=$(opened)
            [ -n "$O" ] || continue
            use_ips "$O"; run_strat "$a" "сайты"; O=$(opened)
            [ -n "$O" ] || continue
            for h in $O; do printf '%s|%s\n' "$h" "$a" >> "$TMP/assign"; done
            UB="$UB $_ub"
            NUSED=$((NUSED + 1))
            F=$(minus "$F" "$O")
        done 3< "$TMP/cands"
        Z2_SITE_RUN=""
    fi
    if [ "$(sh "$ZDIR/netid.sh" "$WAN" 2>/dev/null | head -1)" != "$NETID" ]; then
        st state=stopped stage="готово" msg="сеть сменилась во время проверки — не запоминаю"
        exit 0
    fi
    # проверенные сайты теряют прежние записи, закреплённые получают новые;
    # не проверенные (адрес не узнали) остаются как были. Не открывшиеся
    # ничем — тоже: чаще это провал сети во время проверки (02.11: bbc, linkedin,
    # viber «ничем», а основной обход их открывает), а без записи сайт сутки
    # (ZSKIP) сидел бы на основной стратегии, которая его не открывает.
    # По облачному ревью (PR #18): запись «ничем» живёт 3 суток от даты
    # записи (O; без date -d — не живёт), новые записи — первыми: демон
    # берёт до 3 стратегий по порядку файла, старые не вытесняют новые
    TA=" $(awk '{print $1}' "$TMP/ips.all" | tr '\n' ' ') "
    T=" $(minus "$TA" "$F") "
    D=$(date '+%Y-%m-%d %H:%M')
    O=$(date -d "@$(($(date +%s) - 259200))" '+%Y-%m-%d %H:%M' 2>/dev/null)
    [ -n "$O" ] || O=9999
    {
        while IFS='|' read -r h a; do printf '%s|%s|%s|%s|%s\n' "$KEY" "${NETID#*"|"}" "$h" "$a" "$D"; done < "$TMP/assign"
        [ -f "$ZALT" ] && K="$KEY" T="$T" TA="$TA" O="$O" awk -F'|' '!($1 == ENVIRON["K"] && (index(ENVIRON["T"], " " $3 " ") || (index(ENVIRON["TA"], " " $3 " ") && $5 < ENVIRON["O"])))' "$ZALT"
    } > "$ZALT.tmp" && chmod 600 "$ZALT.tmp" && mv -f "$ZALT.tmp" "$ZALT"
    NOW=$(date +%s)
    # ZSKIP — по всем проверенным (TA), иначе у «ничем» копились дубли
    {
        [ -f "$ZSKIP" ] && K="$KEY" T="$TA" N="$NOW" awk -F'|' '$3 + 72000 > ENVIRON["N"] && !($1 == ENVIRON["K"] && index(ENVIRON["T"], " " $2 " "))' "$ZSKIP"
        for h in $F; do printf '%s|%s|%s\n' "$KEY" "$h" "$NOW"; done
    } > "$ZSKIP.tmp" && chmod 600 "$ZSKIP.tmp" && mv -f "$ZSKIP.tmp" "$ZSKIP"
    NA=$(wc -l < "$TMP/assign")
    NT=$(awk 'END {print NR}' "$TMP/ips.all")
    if [ -n "$SITES_ARG" ]; then
        if [ "$NB" -eq 0 ]; then MSG="открывается и без обхода"
        elif [ "$NA" -gt 0 ]; then MSG="подобрана своя стратегия: $(cut -d'|' -f2 "$TMP/assign" | head -1)"
        elif [ -z "$F" ]; then MSG="основная стратегия открывает — своя не нужна (в режиме «из списка» сайт должен быть в списке)"
        else MSG="не открылся ни одной стратегией — похоже, блок по IP"; fi
    else
        MSG="проверено $NT, через обход $NB, своя стратегия у $NA$([ -n "$F" ] && echo ", не открылись ничем: $(echo $F | wc -w)")"
    fi
    event "сайты$([ -n "$SITES_ARG" ] && echo " ($SITES_ARG)"): $MSG$([ "$NA" -gt 0 ] && echo " — $(cut -d'|' -f1 "$TMP/assign" | head -n 8 | tr '\n' ' ')")$([ -n "$F" ] && echo "; ничем: $(echo $F | tr ' ' '\n' | head -n 8 | tr '\n' ' ')")"
    S_state=done
    st stage="готово" msg="$MSG"
    exit 0
fi

# --- сторож: текущая стратегия -> прежние из истории -> быстрый подбор ----
WD=0
if [ "$MODE" = "check" ]; then
    WD=1
    NB=$(echo $BLOCKED | wc -w)
    # прошла: ничего не сломала и открыла все заблокированные (из 4+ — все, кроме одного)
    passed() {
        run_strat "$1" "$2"
        tail -n 1 "$OUT.results" | awk -F'|' -v nb="$NB" \
            '{ o = $1 - ($2 - nb); need = (nb >= 4) ? nb - 1 : nb; exit !($3 == 0 && o >= need) }'
    }
    # последний прогон не открыл вообще ничего, даже контрольные — это связь.
    # Не «nfqws: …» (не запустился — сломана стратегия, а не связь) и не пустой
    # файл: раньше и то и другое было «нет связи», и сломанную стратегию
    # сторож не менял никогда (ревью PR #20)
    nothing_opened() { tail -n 1 "$OUT.results" | awk -F'|' '{ n = 1; r = ($1 == 0 && $7 !~ /^nfqws: /) } END { exit !(n && r) }'; }
    # что не открылось у последнего прогона: "youtube.com:x28 ..." (для журнала)
    last_fail() { tail -n 1 "$OUT.results" | cut -d'|' -f7 | cut -c1-200; }
    # Хоть один контрольный напрямую по HTTP (порт 80 не закрывают, nfqws сканера между прогонами не запущен):
    # ya.ru любым ответом (Google бывает закрыт целиком — белые списки), Google — 204 (в волну по HTTP отвечает).
    # Адреса — уже найденные ($TMP/ips): DoH мог упасть вместе со связью
    net_alive() {
        for _h in ya.ru www.google.com; do
            _ip=$(awk -v h="$_h" '$1 == h { print $2; exit }' "$TMP/ips")
            _u="http://$_h/"; [ "$_h" = www.google.com ] && _u="http://$_h/generate_204"
            _c=$(curl -s -o /dev/null -m 5 --interface "$WAN" ${_ip:+--resolve $_h:80:$_ip} -w '%{http_code}' "$_u" 2>/dev/null)
            case "$_h:$_c" in
                ya.ru:|ya.ru:000) ;;
                ya.ru:*|*:204) return 0 ;;
            esac
        done
        return 1
    }
    # Волна ТСПУ на Google: HTTPS ко всем его адресам молчит и без обхода, HTTP
    # отвечает — стратегия ни при чём. 03.11 08:01 сторож в волну счёл её
    # сломанной, подбор (Google ожил к концу) заменил рабочую стратегию YOTA и
    # стёр её стратегию YouTube. Запросы сканера мимо AdGuard и основного
    # обхода (выше), nfqws сканера между прогонами не запущен — напрямую.
    # Волна — метка $OUT.wave: следующие 15 мин сторож не проверяет (в начале,
    # до всех запросов), и выход
    wave_google() {
        _g443=$(curl -s -o /dev/null -m 5 --interface "$WAN" --capath "$CA" -w '%{http_code}' https://www.google.com/generate_204 2>/dev/null)
        _g80=$(curl -s -o /dev/null -m 5 --interface "$WAN" -w '%{http_code}' http://www.google.com/generate_204 2>/dev/null)
        # Google закрыт и по HTTP, как и другие чужие сети, а ya.ru открыт — белый список.
        # Метку волны не ставим: подсказка «смените адрес» тут не поможет (11.11: 0 из 37)
        if [ "$_g443" = 000 ] && wl_closed "$_g80"; then
            event "автопроверка: оператор открывает только свои сайты (белые списки) — стратегию не трогаю ($(last_fail))"
            wd_last "белые списки, отложил"
            st state=done stage="готово" msg="белые списки оператора — стратегию не трогаю"
            exit 0
        fi
        [ "$_g443" = 000 ] && [ "$_g80" = 204 ] || return 0
        wave_mark
        event "автопроверка: Google по HTTPS молчит и без обхода, по HTTP отвечает — волна ТСПУ, стратегию не трогаю ($(last_fail))"
        wd_last "волна Google, отложил"
        st state=done stage="готово" msg="волна Google (HTTPS молчит и без обхода) — стратегию не трогаю"
        exit 0
    }
    CUR="z2:$(sh "$MODDIR/service.sh" --zapret2-strategy "${NETID%%"|"*}" "${NETID#*"|"}" 2>/dev/null)"
    [ "$CUR" = z2: ] && CUR=""
    # не узнали текущую — проверять нечего (раньше пустой CUR тоже шёл как «нет связи»)
    [ -n "$CUR" ] || { st state=error msg="не удалось узнать текущую стратегию сети"; exit 1; }
    S_total=2
    st stage="проверяю стратегию сети"
    if [ -n "$CUR" ] && { passed "$CUR" "текущая" || passed "$CUR" "текущая"; }; then
        last=$(awk -F'|' 'END {print $3}' "$EVENTS" 2>/dev/null)
        [ "$last" = "автопроверка: стратегия работает" ] || event "автопроверка: стратегия работает"
        wd_last "работает"
        st state=done stage="готово" msg="текущая стратегия работает"
        exit 0
    fi
    # 16:21 21.10: все сайты разом "не открылись", подбор выбрал стратегию
    # хуже прежней. Связь пропала — не меняем ничего; иначе перепроверка через минуту.
    # «ничего, даже контрольные» — связь, только если и напрямую молчат: стратегия, что ломает весь HTTPS, роняет и
    # контрольные (они идут через неё) — 18.11 Redmi 4X: z_attacker с подбора («1 из 10») так держалась 15 ч,
    # а сеть была жива (пинг, HTTP, DNS)
    if nothing_opened && ! net_alive; then
        event "автопроверка: не открылось вообще ничего, даже контрольные — похоже, связь; стратегию не трогаю"
        wd_last "нет связи, отложил"
        st state=done stage="готово" msg="нет связи — проверка отложена"
        exit 0
    fi
    # сразу, а не после минуты и третьего прогона: в волну они — лишний залп
    wave_google
    FAIL1=$(last_fail)
    st stage="перепроверка через минуту"
    sleep 60
    if passed "$CUR" "текущая"; then
        event "автопроверка: кратковременный сбой ($FAIL1) — через минуту стратегия работает"
        wd_last "работает (был сбой)"
        st state=done stage="готово" msg="кратковременный сбой — стратегия работает"
        exit 0
    fi
    # «ничего, даже контрольные» — связь, только если и напрямую молчат: стратегия, что ломает весь HTTPS, роняет и
    # контрольные (они идут через неё) — 18.11 Redmi 4X: z_attacker с подбора («1 из 10») так держалась 15 ч,
    # а сеть была жива (пинг, HTTP, DNS)
    if nothing_opened && ! net_alive; then
        event "автопроверка: не открылось вообще ничего, даже контрольные — похоже, связь; стратегию не трогаю"
        wd_last "нет связи, отложил"
        st state=done stage="готово" msg="нет связи — проверка отложена"
        exit 0
    fi
    # волна могла начаться за эту минуту
    wave_google
    # 10.11 06:10: сеть мигала (у демона «напрямую сети нет» 06:07–06:12), а сторож сменил
    # рабочую стратегию YOTA. Вывод, не замер (результаты прогона перезаписаны): контрольные
    # открывались через раз, поэтому не сработало «ничего не открылось». Перед заменой —
    # 3 проверки через 5 с, первая неудачная — сеть нестабильна, через 15 мин заново.
    # Проверка — net_alive (выше)
    _nf=0
    for _i in 1 2 3; do
        net_alive || { _nf=$_i; break; }
        [ "$_i" = 3 ] || sleep 5
    done
    if [ "$_nf" -gt 0 ]; then
        event "автопроверка: стратегия не открывает ($(last_fail)), но сеть нестабильна (контрольные по HTTP молчат, проверка $_nf из 3) — стратегию не трогаю"
        wd_last "сеть нестабильна, отложил"
        st state=done stage="готово" msg="сеть нестабильна — проверка отложена"
        exit 0
    fi
    # Без прямых запросов не видно, закрыт ли сайт вообще: в сети без блокировок сторож менял
    # бы стратегию зря. Спрашиваем напрямую только то, что не открылось, и не больше трёх имён
    _df=0; _do=0; _dip=0; _dipn=""
    for _t in $(last_fail); do
        # в журнале имена без www.: www.youtube.com записан как youtube.com
        _h=$(awk -v h="${_t%%:*}" '$1 == h || $1 == "www." h { print $1; exit }' "$TMP/ips")
        _ip=$(awk -v h="$_h" '$1 == h { print $2; exit }' "$TMP/ips")
        [ -n "$_ip" ] || continue
        _df=$((_df + 1))
        _c=$(curl -s -o /dev/null -m 5 --interface "$WAN" --capath "$CA" --resolve "$_h:443:$_ip" -w '%{http_code}' "https://$_h/" 2>/dev/null)
        if [ -n "$_c" ] && [ "$_c" != 000 ]; then
            _do=$((_do + 1))
        else
            # Закрыт ли сам адрес: TLS к нему с чужим именем (example.com). Тишина (rc 28) или сброс соединения — закрыт
            # по адресу, имя и стратегия ни при чём. 16.12 YOTA: фазы Меты — все её адреса 3–4 мин молчат или рвутся и с
            # example.com (x.com жив, через WARP 200), у отдельных адресов окна 20–40 с; в фазу не открывала ни одна
            # стратегия, сторож искал замену v6. Ответ или отказ сервера (alert TLS, «нет соединения» rc 7) — адрес жив
            _x=$(curl -sSk -o /dev/null -m 5 --interface "$WAN" --resolve "example.com:443:$_ip" https://example.com/ 2>&1; echo " rc=$?")
            case "$_x" in *" rc=28"|*"reset by peer"*) _dip=$((_dip + 1)); _dipn="$_dipn ${_h#www.}" ;; esac
        fi
        [ "$_df" -ge 3 ] && break
    done
    # Но если через стратегию не открылись и контрольные (ya.ru, google.com — без блокировок), она сама ломает
    # сайты: «напрямую открыты» тогда значит «стратегия вредна», и её надо менять (18.11 Redmi 4X за раздачей 13T:
    # z_attacker не открывала ничего, сторож оставлял её — «блокировки нет»)
    _brk=0
    case " $(last_fail) " in *" ya.ru:"*|*" google.com:"*|*" www.google.com:"*) _brk=1 ;; esac
    if [ "$_brk" = 0 ] && [ "$_df" -gt 0 ] && [ "$_do" = "$_df" ]; then
        event "автопроверка: стратегия не открывает ($(last_fail)), но напрямую сайты открыты — блокировки нет, не меняю"
        wd_last "работает (напрямую открыто)"
        st state=done stage="готово" msg="сайты открыты напрямую — блокировки нет"
        exit 0
    fi
    # каждый неоткрытый либо открыт напрямую, либо закрыт по адресу — заменой стратегии не помочь. Только если
    # проверены все неоткрытые (не больше трёх, у каждого нашёлся адрес): иначе среди остальных может быть её поломка
    _nl=$(last_fail | wc -w); _nl=$((_nl))   # toybox wc может дать число с пробелами
    if [ "$_brk" = 0 ] && [ "$_dip" -gt 0 ] && [ $((_do + _dip)) = "$_df" ] && [ "$_df" = "$_nl" ]; then
        event "автопроверка: стратегия не открывает ($(last_fail)), но адреса молчат или рвут соединение и без имени (${_dipn# }) — закрыты по адресу, стратегию не трогаю"
        wd_last "закрыто по адресу, не меняю"
        st state=done stage="готово" msg="сайты закрыты по адресу — стратегия ни при чём"
        exit 0
    fi
    if [ "$AUTOPICK" = 0 ]; then
        event "автопроверка: стратегия не открывает ($(last_fail)) — автоподбор выключен, не меняю"
        wd_last "не открывает, автоподбор выключен"
        st state=done stage="готово" msg="стратегия не открывает сайты, автоподбор выключен"
        exit 0
    fi
    event "автопроверка: стратегия не открывает ($(last_fail)) — ищу замену"
    # прежние стратегии этой сети и сетей с тем же названием (YOTA = 25011 и
    # 25002) — по их ключам, новые первыми, без повторов. История: ключ|стратегия|дата|заметка
    KEYS=$(L="${NETID#*"|"}" K="${NETID%%"|"*}" awk -F'|' '$3 == ENVIRON["L"] { printf "%s ", $1 } END { print ENVIRON["K"] }' /data/adb/vpn_tether_zapret2_nets 2>/dev/null)
    [ -n "$KEYS" ] || KEYS="${NETID%%"|"*}"
    KS=" $KEYS " awk -F'|' 'index(ENVIRON["KS"], " " $1 " ") && $2 != "" { l[++n] = "z2:" $2 } END { for (i = n; i >= 1; i--) if (!(l[i] in s)) { s[l[i]] = 1; print l[i] } }' \
        "$HIST2" 2>/dev/null > "$TMP/hist"
    S_total=$((S_done + $(wc -l < "$TMP/hist")))
    st stage="пробую прежние стратегии"
    while IFS= read -r a; do
        z2_allowed "${a#z2:}" || continue
        [ -n "$a" ] && [ "$a" != "$CUR" ] || continue
        if passed "$a" "история" && passed "$a" "история"; then
            if [ "$(sh "$ZDIR/netid.sh" "$WAN" 2>/dev/null | head -1)" != "$NETID" ]; then
                wd_last "сеть сменилась во время проверки"
                st state=done stage="готово" msg="сеть сменилась во время проверки — не запоминаю"
                exit 0
            fi
            r=$(sh "$MODDIR/webctl.sh" znet2-set "${a#z2:}" "автопроверка: прежняя рабочая" 2>/dev/null)
            # не сохранилась — не «починил», а дальше по истории и подбор (ревью PR #20)
            case "$r" in
                OK*) ;;
                *) event "автопроверка: прежнюю не сохранил (${r:-нет ответа}) — пробую дальше"; continue ;;
            esac
            event "автопроверка: вернул прежнюю стратегию: $a"
            wd_last "починил: прежняя стратегия"
            st state=done stage="готово" msg="вернул прежнюю рабочую стратегию"
            exit 0
        fi
    done < "$TMP/hist"
    event "автопроверка: прежние не подошли — быстрый подбор"
    MODE=quick
fi

if [ "$MODE" = quick ] || [ "$MODE" = full ]; then
    # Каждая стратегия nfqws2 сама перебирает приёмы — пробуем все (70): ~6 мин на 13T (20.11), на слабых
    # телефонах дольше. Текущая сети — первой
    [ -n "$CUR" ] || CUR="z2:$(sh "$MODDIR/service.sh" --zapret2-strategy "${NETID%%"|"*}" "${NETID#*"|"}" 2>/dev/null)"
    z2_list "${CUR#z2:}" > "$TMP/z2list"
    S_total=$((S_done + $(wc -l < "$TMP/z2list")))
    st stage="подбор стратегии nfqws2"
    while IFS= read -r a; do
        [ -n "$a" ] && run_strat "z2:$a" "$([ "$MODE" = full ] && echo полный || echo быстрый)"
        # от сторожа — до первой, открывшей всё без поломок: меньше залп (31.10)
        [ "$MODE0" = check ] && tail -n 1 "$OUT.results" | awk -F'|' '{ exit !($2 > 0 && $1 == $2 && $3 == 0) }' && break
    done < "$TMP/z2list"
fi

# Повтор прогонов, где не открылся один контрольный (ya.ru или Google — они открываются и без обхода): мешала сеть,
# а не стратегия. 03.12 17:12 YOTA: ~4 мин всё через обход висело (напрямую Google отвечал — волной не распознано),
# 26 стратегий подряд дали 1–2 из 11 вместо утренних 10/11, через 20 мин они же — 11/11; brk=1 стоял ровно на прогонах
# окна. brk=2 (оба контрольных) — стратегия ломает всё сама, не повторяем. В таблице остаётся лучший из двух прогонов.
# Только если напрямую открылись оба контрольных: с одним ya.ru brk=1 — это и «ломает всё», а окно, где Google закрыт
# уже на старте (17:43), так не поймать вовсе.
_rr=0; case " $BASE_OK " in *" ya.ru "*) case " $BASE_OK " in *" www.google.com "*) _rr=1 ;; esac ;; esac
if [ "$MODE0" != check ] && [ "$_rr" = 1 ]; then
    awk -F'|' '$3 == 1 && $6 != "проверка" && $7 !~ /^nfqws: / { print NR "|" $6 "|" $5 }' "$OUT.results" | head -n 40 > "$TMP/rerun"
    if [ -s "$TMP/rerun" ]; then
        _rn=$(wc -l < "$TMP/rerun"); _rb=0
        S_total=$((S_total + _rn))
        st stage="повтор: не открылся контрольный сайт"
        while IFS='|' read -r _n _st a; do
            _RERUN=1; run_strat "$a" "$_st"; _RERUN=""
            # новая строка — последняя; лучше прежней (меньше поломок, или столько же и больше открыла) — на её место
            NEW=$(tail -n 1 "$OUT.results") N="$_n" awk '{ l[NR] = $0 } END {
                split(ENVIRON["NEW"], b, "|"); split(l[ENVIRON["N"] + 0], o, "|")
                bt = (b[7] ~ /^nfqws: /) ? 0 : (b[3] + 0 < o[3] + 0 || (b[3] + 0 == o[3] + 0 && b[1] + 0 > o[1] + 0))
                for (i = 1; i < NR; i++) print ((i == ENVIRON["N"] + 0 && bt) ? ENVIRON["NEW"] : l[i])
                exit (bt ? 0 : 1) }' "$OUT.results" > "$TMP/res2"
            [ $? -eq 0 ] && _rb=$((_rb + 1))
            mv -f "$TMP/res2" "$OUT.results"
        done < "$TMP/rerun"
        event "подбор: не открылся контрольный сайт у $_rn — повторил, лучше стало у $_rb"
    fi
fi

{ [ "$MODE" = quick ] || [ "$MODE" = full ]; } && [ "$MODE0" != check ] && slow_drop

# перепроверка лучших: случайный успех не должен выиграть
st stage="перепроверяю лучшие"
# лучшие для группы: поломки других сайтов не в счёт, её стратегия к ним не применяется
top_grp() { # top_grp РЕГУЛЯРКА ПОЛЕ_ВРЕМЕНИ СКОЛЬКО
    awk -F'|' -v re="$1" -v t="$2" '$7 !~ /^nfqws: / { n = split($7, d, " "); f = 0; for (i = 1; i <= n; i++) if (d[i] ~ re) f++; print f "|" $t + 0 "|" $5 }' "$OUT.results" | \
        sort -t'|' -k1,1n -k2,2n | cut -d'|' -f3 | awk '!s[$0]++' | head -n "$3"
}
best 3 > "$TMP/top"
# + основная сети: перепроверка и ей (03.12: с одним прогоном против трёх у лучших она уезжала вниз, а наверх —
# её же копии, которым повезло в первом круге; у похожих стратегий время одного прогона пляшет сильнее разницы)
[ -n "$CUR" ] && echo "$CUR" >> "$TMP/top"
# + 2 лучших именно для YouTube и Discord (могут не попасть в общие 3)
[ "$NBY" -gt 0 ] && top_grp "$YT_RE" 8 2 >> "$TMP/top"
[ "$NBD" -gt 0 ] && top_grp "$DC_RE" 9 2 >> "$TMP/top"
awk '!s[$0]++' "$TMP/top" > "$TMP/top2" && mv -f "$TMP/top2" "$TMP/top"
S_total=$((S_done + $(wc -l < "$TMP/top") * 2))
while IFS= read -r a; do
    [ -n "$a" ] || continue
    run_strat "$a" "проверка"
    run_strat "$a" "проверка"
done < "$TMP/top"

# Лучшая: ничего не ломает, открыла больше заблокированных (по худшему из
# прогонов), перепроверена, быстрее. Та же логика, что у таблицы в WebUI.
MSG=""
NB=$(echo $BLOCKED | wc -w)
# Строка: "открыла|стратегия"
pick() {
    awk -F'|' -v nb="$NB" -v reserve=" $Z2_RESERVED " -v cur="$CUR" '
    # nfqws2 не запустился: в $7 текст ошибки, а не сайты — иначе такая
    # стратегия считалась открывшей почти всё
    $7 ~ /^nfqws: / { next }
    { a = $5; brk = $3 + 0; o = nb - split($7, d, " ")
      if (!(a in runs)) { mo[a] = o; mb[a] = brk }
      runs[a]++; ms[a] += $4
      if (o < mo[a]) mo[a] = o
      if (brk > mb[a]) mb[a] = brk }
    END {
      for (a in runs) {
        # запасные не выбираем, кроме текущей сети (выбрана вручную — может и остаться)
        if (a != cur && index(reserve, " " substr(a,4) " ")) continue
        if (mb[a] > 0 || mo[a] <= 0) continue
        o = mo[a]; t = ms[a] / runs[a]
        if (b == "" || o > bo || (o == bo && runs[a] > br) || (o == bo && runs[a] == br && t < bt)) { b = a; bo = o; br = runs[a]; bt = t }
      }
      if (b != "") print bo "|" b
    }' "$OUT.results"
}
BEST=$(pick)
if [ "$PERNET" = "1" ] && [ -n "$BEST" ]; then
    if [ -z "${NETID%%"|"*}" ]; then
        MSG="не понял, что за сеть — стратегия не запомнена, примени вручную"
    elif [ "$AUTOPICK" = 0 ]; then
        MSG="автоподбор выключен, стратегию не меняю — выберите в таблице"
    elif [ "$(sh "$ZDIR/netid.sh" "$WAN" 2>/dev/null | head -1)" != "$NETID" ]; then
        MSG="сеть сменилась во время подбора — не запоминаю"
    else
        how="открыла ${BEST%%"|"*} из $NB"
        _b="${BEST#*"|"}"
        r=$(sh "$MODDIR/webctl.sh" znet2-set "${_b#z2:}" "подбор: $how" 2>/dev/null)
        case "$r" in
            OK*) MSG="лучшая (${_b#z2:}) запомнена для сети «${NETID#*"|"}» ($how)" ;;
            *)   MSG="не удалось запомнить: ${r#ERR }" ;;
        esac
    fi
elif [ -z "$BEST" ]; then
    MSG="ни одна стратегия не открыла заблокированные сайты без поломок"
fi

# История подборов сети (04.12): ТСПУ меняется от часа к часу (04.12: все сайты открыли 21–49 стратегий из 73 в разных
# подборах), один подбор — снимок. Пишем быстрый (полный) проход: в нём у всех стратегий одна попытка на сайт —
# сравнение честное. Только общий подбор nfqws2 по кнопке на своём наборе сайтов и той же сети: у сторожа подбор
# обрывается на первой подошедшей, у ручных сайтов другой набор. Храним 5 последних на сеть
hist_save() {
    local k="${NETID%%"|"*}" t
    [ -n "$k" ] || return 0
    t=$(date +%s)
    {
        # прежние: чужие сети — как есть, свои — 4 последних подбора (+ этот = 5)
        [ -f "$ZSCANH" ] && K="$k" awk -F'|' 'NR == FNR { if ($1 == ENVIRON["K"] && !s[$2]++) e[++n] = $2; next }
            $1 != ENVIRON["K"] { print; next }
            { for (i = n - 3; i <= n; i++) if (i >= 1 && $2 == e[i]) { print; next } }' "$ZSCANH" "$ZSCANH"
        K="$k" T="$t" awk -F'|' '($6 == "быстрый" || $6 == "полный") && $5 ~ /^z2:/ && $7 !~ /^nfqws: / {
            print ENVIRON["K"] "|" ENVIRON["T"] "|" substr($5, 4) "|" $1 "|" $2 "|" $3 "|" $4 "|" $7 }' "$OUT.results"
    } > "$ZSCANH.tmp" && chmod 600 "$ZSCANH.tmp" && mv -f "$ZSCANH.tmp" "$ZSCANH"
}
if [ -z "$SITES_ARG" ] && [ "$MODE0" != check ] && \
   { [ "$MODE" = quick ] || [ "$MODE" = full ]; } && \
   [ "$(sh "$ZDIR/netid.sh" "$WAN" 2>/dev/null | head -1)" = "$NETID" ]; then
    hist_save
fi

if [ "$WD" = 1 ]; then
    event "автопроверка: подбор — ${MSG:-готово}"
    case "$MSG" in лучшая*) wd_last "починил: подбор" ;; *) wd_last "не починил: ${MSG:-нет стратегии}" ;; esac
else
    event "подбор ($MODE): ${MSG:-готово}"
fi
S_state=done
st stage="готово" msg="$MSG"
