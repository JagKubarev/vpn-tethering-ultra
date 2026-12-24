#!/system/bin/sh
# netdiag.sh — замер «полумёртвой» сети и путей Telegram (03.12, Wi-Fi соседей: TCP почти ко всему — ICMP «нет
# маршрута», ping и WARP живы; приложение Telegram молчит на площадке WARP DME, веб — работает).
# Запуск на телефоне (root):  su -c sh /data/local/tmp/vtnet/netdiag.sh
# Итог — на экран и в /data/local/tmp/vtnet/diag-<время>.txt. Ничего не меняет, кроме одного временного правила:
# группа 3994 (проверки демона) на время замера — мимо метки WARP, чтобы проверить «напрямую» и адреса Telegram;
# снимается при выходе. В модуль не входит.
D=/data/local/tmp/vtnet
MOD=/data/adb/modules/vpn-to-hotspot-usb
ST=$MOD/status
LOGF=/data/local/tmp/vpn_tether.log
mkdir -p $D
OUT=$D/diag-$(date +%H%M%S).txt
T=$D/t.$$
CURL=$(command -v curl) || CURL=$MOD/bin/curl
TG4="149.154.175.53 149.154.167.51 149.154.175.100 149.154.167.91 91.108.56.130 149.154.167.220"
TG6="2001:b28:f23d:f001::a 2001:67c:4e8:f002::a 2001:b28:f23d:f003::a 2001:67c:4e8:f004::a 2001:b28:f23f:f005::a"
TDP=""; RULE=0

cleanup() {
    [ "$RULE" = 1 ] && iptables -t mangle -D VPN_WARP_OUT -m owner --gid-owner 3994 -j RETURN 2>/dev/null
    [ -n "$TDP" ] && kill "$TDP" 2>/dev/null
    rm -f "$T".*
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

say() { echo "$*" | tee -a "$OUT"; }

# probe <метка> <группа> <доп. ключи curl> <url> — одна строка вердикта
probe() {
    local r c code t e
    r=$(su 0 -g "$2" -c "$CURL -sk -v -m 5 -o /dev/null -w 'W %{time_connect} %{http_code} %{time_total}\n' $3 '$4'" 2>&1)
    e=$(echo "$r" | grep -oE "No route to host|Connection refused|Network is unreachable|Connection timed out|timed out|Could not resolve[^)]*|Connection reset[^)]*|Permission denied|SSL[^,]*" | head -n 1)
    set -- "$1" $(echo "$r" | sed -n 's/^W //p' | tail -n 1)
    c=$2; code=$3; t=$4
    if [ -n "$code" ] && [ "$code" != 000 ]; then echo "$1: ответ $code за ${t}с"
    elif [ -n "$c" ] && [ "$c" != "0.000000" ]; then echo "$1: TCP есть (${c}с), ответа нет${e:+ — $e}"
    else
        case "$e" in
            "No route to host") echo "$1: ОТКАЗ — ICMP «нет маршрута»" ;;
            "Connection refused") echo "$1: ОТКАЗ — RST" ;;
            *timed\ out*) echo "$1: тайм-аут (тишина)" ;;
            "") echo "$1: нет соединения" ;;
            *) echo "$1: $e" ;;
        esac
    fi
}
# пачка проб параллельно, вывод по порядку: run <файл со строками «метка|группа|ключи|url»>
run() {
    local n=0 l a b c u ps="" p
    while IFS='|' read -r a b c u; do
        n=$((n + 1)); ( probe "$a" "$b" "$c" "$u" > "$T.$n" ) &
        ps="$ps $!"
    done < "$1"
    # только свои пробы: голый wait ждал бы и фоновый tcpdump — вечно
    for p in $ps; do wait "$p"; done
    local i=1; while [ $i -le $n ]; do cat "$T.$i" | tee -a "$OUT"; i=$((i + 1)); done
}

WAN=$(sed -n 's/^wan=//p' $ST); NK=$(sed -n 's/^net_key=//p' $ST)
GW=$(ip route show table "$WAN" 2>/dev/null | awk '/^default/ {print $3; exit}')
IP4=$(ip -4 addr show "$WAN" 2>/dev/null | awk '/inet / {print $2; exit}')
say "=== netdiag $(date '+%d.%m %H:%M:%S') — сеть $NK, $WAN $IP4, шлюз ${GW:-?}"
say "статус: dns=$(sed -n 's/^dns_state=//p' $ST) alt=$(sed -n 's/^dns_alt=//p' $ST) degraded=$(sed -n 's/^dns_degraded=//p' $ST) warp=$(sed -n 's/^warp=//p' $ST) colo=$(sed -n 's/^warp_colo=//p' $ST) opera=$(sed -n 's/^opera=//p' $ST)"

say "--- ping"
for h in $GW 77.88.8.8 1.1.1.1 8.8.8.8; do
    r=$(ping -c 2 -W 2 "$h" 2>/dev/null | grep -oE "[0-9]+ received|rtt [^ ]+ = [0-9.]+/[0-9.]+" | tr '\n' ' ')
    say "$h: ${r:-нет ответа}"
done
say "--- кто на пути к 77.88.8.8 (TTL 1–4)"
for n in 1 2 3 4; do
    r=$(ping -c 1 -W 1 -t $n 77.88.8.8 2>&1 | grep -oE "From [0-9.]+|bytes from [0-9.]+" | head -n 1)
    say "хоп $n: ${r:-тишина}"
done

# ICMP «недоступен»/«TTL истёк» на WAN — от кого отказы (на время проб)
if command -v tcpdump >/dev/null 2>&1 && [ -n "$WAN" ]; then
    tcpdump -n -l -i "$WAN" 'icmp and (icmp[0]=3 or icmp[0]=11)' > "$T.icmp" 2>/dev/null &
    TDP=$!
fi
iptables -t mangle -I VPN_WARP_OUT 1 -m owner --gid-owner 3994 -j RETURN 2>/dev/null && RULE=1

say "--- напрямую через $WAN (без обхода и без WARP)"
OPS=$(grep -oE "firefox: готов за [0-9]+ с \(сервер [0-9.]+" $LOGF 2>/dev/null | tail -n 1 | grep -oE "[0-9.]+$")
{
    echo "ya.ru 77.88.55.242|3994||https://77.88.55.242/"
    echo "www.google.com https|3994||https://www.google.com/generate_204"
    echo "www.google.com http|3994||http://www.google.com/generate_204"
    echo "1.1.1.1 (Cloudflare)|3994||https://1.1.1.1/cdn-cgi/trace"
    echo "dns.google 8.8.8.8|3994||https://8.8.8.8/resolve?name=ya.ru"
    echo "MASQUE 162.159.198.2:443|3994||https://162.159.198.2/"
    [ -n "$OPS" ] && echo "Firefox VPN $OPS:2499|3994||https://$OPS:2499/"
    for a in $TG4; do echo "Telegram $a|3994||https://$a/"; done
} > "$T.list"
run "$T.list"

if [ -d /sys/class/net/warp0 ]; then
    say "--- через WARP (warp0): $(su 0 -g 3999 -c "$CURL -sk -m 5 --interface warp0 https://1.1.1.1/cdn-cgi/trace" 2>/dev/null | grep -E '^(colo|warp)=' | tr '\n' ' ')"
    : > "$T.list"
    for a in $TG4; do echo "Telegram $a|3999|--interface warp0|https://$a/" >> "$T.list"; done
    if ip -6 addr show warp0 2>/dev/null | grep -q "inet6 [23]"; then
        for a in $TG6; do echo "Telegram [$a]|3999|-6 --interface warp0|https://[$a]/" >> "$T.list"; done
    else say "(у warp0 нет IPv6 — IPv6 Telegram не проверить)"; fi
    run "$T.list"
else
    say "--- WARP: туннеля нет"
fi

r=$(su 0 -g 3999 -c "$CURL -sk -m 6 --socks5 127.0.0.1:18080 https://1.1.1.1/cdn-cgi/trace" 2>/dev/null | grep -E '^(colo|loc)=' | tr '\n' ' ')
if [ -n "$r" ]; then
    say "--- через Firefox VPN (SOCKS 127.0.0.1:18080): $r"
    : > "$T.list"
    for a in $TG4; do echo "Telegram $a|3999|--socks5 127.0.0.1:18080|https://$a/" >> "$T.list"; done
    run "$T.list"
else
    say "--- Firefox VPN: прокси не отвечает"
fi

iptables -t mangle -D VPN_WARP_OUT -m owner --gid-owner 3994 -j RETURN 2>/dev/null; RULE=0
[ -n "$TDP" ] && { sleep 1; kill "$TDP" 2>/dev/null; TDP=""; }
if [ -s "$T.icmp" ]; then
    say "--- ICMP-отказы на $WAN (от кого → кому)"
    sed -E 's/^[0-9:.]+ IP ([0-9.]+) > [0-9.]+: ICMP (.*)$/\1: \2/' "$T.icmp" | cut -c1-110 | sort | uniq -c | sort -rn | head -n 12 | tee -a "$OUT"
else
    say "--- ICMP-отказов на $WAN не было"
fi
say "--- журнал демона, последние события"
grep -E "Network change|WARNING|DoH|площадк|firefox: (готов|прокси)" $LOGF 2>/dev/null | tail -n 8 | cut -c1-160 | tee -a "$OUT"
say "=== итог в $OUT"
