#!/system/bin/sh
# Логгер связи 16.12 (метро: демон пишет «сети нет», а TCP 443 стенда к тому же адресу живой). Раз в STEP с параллельно,
# по 3 с на пробу, двумя путями: «s» — как стенд (vtgid 3984, мимо обхода, AdGuard и DNS телефона), «d» — как демон
# (su -g 3999 у DNS, su -g 3994 у проверок «TCP мёртв»). Строка на круг: время, wan, байты за круг, мс ответа или x:
#   op_d/op_s — DNS оператора UDP 53; g8_d — 8.8.8.8 UDP 53; dpx — свой dnsproxy 127.0.0.1:5354 (уникальное имя -> DoH);
#   doh_s — новое соединение DoH к 1.1.1.1; y_s/y_d — https://77.88.55.242/ (как warp_td_probe); f_s/f_d — http://140.82.121.4/;
#   png — ping 77.88.8.8. Мс — с запуском su/vtgid (~100–150 мс): важно «ответ или x». Стоп: touch $D/ml.stop; сам — через DUR с или при заряде < 10%. Итог: $O
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb
D=/data/local/tmp/dq1; O=${O:-$D/ml.txt}; T=$D/ml.tmp
VG=$M/bin/vtgid-arm64; BB=/data/adb/ksu/bin/busybox
G=3984; DG=3999; CG=3994
STEP=${STEP:-5}; DUR=${DUR:-28800}
W=""; OP=""
ms() { awk '{printf "%d", $1 * 1000}' /proc/uptime; }   # не date +%s%N: mksh считает в 32 битах
rules() {   # -I|-D на текущий $W
    iptables -w 2 -t nat $1 OUTPUT -m owner --uid-owner 0 --gid-owner $G -j RETURN
    iptables -w 2 -t mangle $1 OUTPUT -o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x01000000/0x01000000
    iptables -w 2 -t mangle $1 VPN_ZAPRET -m connmark --mark 0x01000000/0x01000000 -j RETURN
}
rules_on() { [ -n "$W" ] && rules -D 2>/dev/null; W=$(grep '^wan=' $M/status | cut -d= -f2); rules -I 2>/dev/null; }
ensure() {
    w=$(grep '^wan=' $M/status | cut -d= -f2)
    [ "$w" != "$W" ] && { echo "$(date +%T) wan $W -> $w" >> $O; rules_on; OP=""; return; }
    iptables -w 2 -t mangle -C VPN_ZAPRET -m connmark --mark 0x01000000/0x01000000 -j RETURN 2>/dev/null || { rules_on; return; }
    iptables -w 2 -t nat -S OUTPUT | grep -nE "gid-owner $G -j RETURN|ADGUARD" | head -1 | grep -q "gid-owner" || { rules -D 2>/dev/null; rules -I; }
}
clean() { [ -n "$W" ] && rules -D 2>/dev/null; rm -rf $T; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
opdns() { dumpsys connectivity 2>/dev/null | grep -oE "InterfaceName: [^ ]+|DnsAddresses: \[[^]]*\]" | \
    awk -v w="$W" '$0 == "InterfaceName: " w {f = 1; next} f && /^DnsAddresses/ {print; exit} /^InterfaceName/ {f = 0}' | \
    grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | head -1; }
udp() {   # имя путь(s|d|r) адрес порт — запрос A pNNN.example.com, мс до первого байта ответа
    f=$T/$1.out; : > $f; l=$(printf 'p%09d' $(( $(date +%s) % 100000 * 10000 + RANDOM % 10000 )))
    c="$BB nc -u -w 3 $3 $4"
    case $2 in s) c="$VG $G -c '$c'" ;; d) c="su -g $DG -c '$c'" ;; esac
    t0=$(ms)
    printf '\022\064\001\000\000\001\000\000\000\000\000\000\012%s\007example\003com\000\000\001\000\001' "$l" | eval "$c" > $f 2>/dev/null &
    while [ ! -s $f ] && [ $(( $(ms) - t0 )) -lt 3000 ]; do sleep 0.05; done
    [ -s $f ] && r=$(( $(ms) - t0 )) || r=x
    echo "$1=$r" > $T/$1   # без kill: nc сам по -w 3; kill пробы под su (setsid) снимал TERM-ом весь логгер
}
url() {   # имя путь(s|d) URL [заголовки] — мс до ответа (код не 000), иначе x
    c="curl -sk -o /dev/null -m 3 --interface $W -w %{http_code}:%{time_total} '$3'"
    case $2 in s) r=$($VG $G -c "$c" 2>/dev/null) ;; d) r=$(su -g $CG -c "$c" 2>/dev/null) ;; esac
    case "$r" in 000*|"") r=x ;; *) r=$(echo "${r#*:}" | awk '{printf "%d", $1 * 1000}') ;; esac
    echo "$1=$r" > $T/$1
}
mkdir -p $T; rm -f $D/ml.stop
echo "=== старт $(date '+%d.%m %T') STEP=$STEP DUR=$DUR" >> $O
rules_on
t0=$(date +%s); lastop=0; rx0=0; tx0=0
while [ $(( $(date +%s) - t0 )) -lt $DUR ] && [ ! -f $D/ml.stop ]; do
    ensure
    now=$(date +%s)
    [ -z "$OP" ] || [ $((now - lastop)) -ge 60 ] && { OP=$(opdns); lastop=$now; }
    rm -f $T/*
    [ -n "$OP" ] && { udp op_d d $OP 53 & udp op_s s $OP 53 & }
    udp g8_d d 8.8.8.8 53 &
    udp dpx r 127.0.0.1 5354 &
    url doh_s s "https://1.1.1.1/dns-query?name=p$RANDOM.example.com&type=A" &
    url y_s s https://77.88.55.242/ &
    url y_d d https://77.88.55.242/ &
    url f_s s http://140.82.121.4/ &
    url f_d d http://140.82.121.4/ &
    ( a=$(ms); ping -c 1 -W 2 -I $W 77.88.8.8 >/dev/null 2>&1 && echo "png=$(( $(ms) - a ))" > $T/png || echo "png=x" > $T/png ) &
    sleep 3.4
    rx=$(cat /sys/class/net/$W/statistics/rx_bytes 2>/dev/null); tx=$(cat /sys/class/net/$W/statistics/tx_bytes 2>/dev/null)
    echo "$(date +%T) $W rx=$(( (rx - rx0) / 1024 )) tx=$(( (tx - tx0) / 1024 )) op=$OP $(cat $T/op_d $T/op_s $T/g8_d $T/dpx $T/doh_s $T/y_s $T/y_d $T/f_s $T/f_d $T/png 2>/dev/null | tr '\n' ' ')" >> $O
    rx0=$rx; tx0=$tx
    b=$(cat /sys/class/power_supply/battery/capacity 2>/dev/null)
    [ -n "$b" ] && [ "$b" -lt 10 ] && { echo "$(date +%T) заряд $b% — стоп" >> $O; break; }
    sleep $((STEP - 3))
done
echo "=== конец $(date '+%d.%m %T')" >> $O
