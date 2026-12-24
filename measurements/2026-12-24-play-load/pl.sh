#!/system/bin/sh
# Стенд 24.12: Google Play глазами — ставит приложения по списку и раз в ~1 с пишет ход. sh pl.sh МАКС_СЕК пакет...
# Касается экрана, только пока в фокусе Play. Уже стоявшие приложения пропускает; поставленные — в $D/mine (удалить: sh pl.sh clean).
[ "$(id -u)" = 0 ] || exit 1
D=/data/local/tmp/plb; mkdir -p $D; L=/data/local/tmp/vpn_tether.log; M=/data/adb/modules/vpn-to-hotspot-usb
if [ "$1" = clean ]; then for p in $(sort -u $D/mine); do echo "$p $(pm uninstall $p 2>&1)"; done; input keyevent HOME; exit; fi
max=$1; shift; W=$(grep '^wan=' $M/status | cut -d= -f2)
# AB=1: через одно приложение UDP 443 Play к стойкам — в гонку QUIC модуля (одно правило nat OUTPUT, снимается само)
QR="OUTPUT -o $W -p udp --dport 443 -m owner --uid-owner 10134 -j VPN_YT_QRACE"; q=0
qoff() { while iptables -w 2 -t nat -D $QR 2>/dev/null; do :; done; }
qon() { qoff; n=$(iptables -w 2 -t nat -S OUTPUT | grep '^-A' | grep -n 'j ADGUARD_OUTPUT$' | cut -d: -f1); iptables -w 2 -t nat -I OUTPUT ${n:-1} ${QR#OUTPUT }; }
[ -n "$AB" ] && { trap qoff EXIT; trap 'exit 1' INT TERM HUP; }
foc() { dumpsys window 2>/dev/null | grep mCurrentFocus | grep -q com.android.vending; }
ui() { rm -f $D/u.xml; timeout 12 uiautomator dump $D/u.xml >/dev/null 2>&1; tr '>' '\n' < $D/u.xml 2>/dev/null; }
rx() { awk -v w="$W:" '$1 == w { print $2 }' /proc/net/dev; }
prog() { dumpsys package installs 2>/dev/null | awk -v p="$1" '/Active install/{a=1} /Finalized/{exit} /Active Session/{k=0} index($0,"appPackageName=" p " "){k=1} k && /mClientProgress=/{ sub(/.*mClientProgress=/,""); print $1; exit }'; }
sess() { dumpsys package installs 2>/dev/null | awk '/Finalized/{exit} {print}' | grep "appPackageName=$1 "; }
for p in "$@"; do
    pm path $p >/dev/null 2>&1 && { echo "$p | уже стоит"; continue; }
    lb=""; [ -n "$AB" ] && { if [ $q = 0 ]; then qoff; lb="как есть | "; q=1; else qon; lb="гонка QUIC | "; q=0; fi; }
    am start -a android.intent.action.VIEW -d "market://details?id=$p" -p com.android.vending >/dev/null 2>&1
    t0=$(date +%s); b=""; i=0
    # uiautomator вызывает тост «спецвозможности включены» поверх кнопки: считываем один раз и ждём, пока он уйдёт
    while [ $i -lt 8 ] && [ -z "$b" ]; do sleep 1.5; foc || { i=$((i+1)); continue; }
        b=$(ui | grep -E '(text|content-desc)="(Установить|Install)"' | grep -oE 'bounds="[^"]*"' | head -1 | tr -c '0-9' ' '); i=$((i+1)); done
    [ -n "$b" ] || { echo "$p | нет кнопки: $(tr '>' '\n' < $D/u.xml 2>/dev/null | grep -oE 'text="[^"]+"' | head -6 | tr '\n' ' ')"; continue; }
    tp=$(( $(date +%s) - t0 )); set -- $b "$@"; x=$((($1+$3)/2)); y=$((($2+$4)/2)); shift 4
    foc || { echo "$p | не Play в фокусе"; continue; }
    sleep 4.5; echo $p >> $D/mine; s=$(date +%s); k=0
    while [ $k -lt 3 ]; do foc || break; input tap $x $y; k=$((k+1)); sleep 2.5; [ -n "$(sess $p)" ] && break; pm path $p >/dev/null 2>&1 && break; done
    [ $k -gt 1 ] && echo "  тапов: $k (y=$y)"; r0=$(rx); rl=$r0; last=""; st=0; stm=0; stt=0; first=""; : > $D/$p.t; ok=0
    while [ $(( $(date +%s) - s )) -lt $max ]; do
        sleep 0.7; n=$(( $(date +%s) - s )); r=$(rx); g=$(prog $p); pm path $p >/dev/null 2>&1 && { ok=1; break; }
        echo "$n $(( (r - rl) / 1024 )) ${g:--}" >> $D/$p.t
        [ -z "$first" ] && [ $((r - r0)) -gt 2000000 ] && first=$n
        rl=$r
    done
    n=$(( $(date +%s) - s )); sz=$(du -k $(dirname $(pm path $p 2>/dev/null | head -1 | cut -d: -f2) 2>/dev/null)/*.apk 2>/dev/null | awk '{s+=$1} END{print int(s/1024)}')
    [ $q = 0 ] && [ -n "$AB" ] && { iptables -w 2 -t nat -C $QR 2>/dev/null || lb="ПРАВИЛО ПРОПАЛО | "; }
    echo "$p | $lb$([ $ok = 1 ] && echo поставлено || echo НЕ УСПЕЛО) за ${n} с | апк $sz МБ, по сети $(( ($(rx) - r0) / 1048576 )) МБ | первые 2 МБ на ${first:--} с | $(date -d @$s +%T)"
done
