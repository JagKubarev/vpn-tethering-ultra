#!/system/bin/sh
# Оставляем бинари под архитектуру устройства ($ARCH ставит Magisk/KSU/Apatch)
case "$ARCH" in
    arm64)
        rm -f "$MODPATH/bin/conntrack-arm" "$MODPATH/bin/dnsproxy-arm" "$MODPATH/bin/vtfox-arm" "$MODPATH/bin/hev-socks5-tproxy-arm"               "$MODPATH/bin/amneziawg-go-arm" "$MODPATH/bin/awg-arm"
        set_perm "$MODPATH/bin/conntrack-arm64" 0 0 0755
        set_perm "$MODPATH/bin/dnsproxy-arm64"  0 0 0755
        rm -f "$MODPATH/bin/nfqws2-arm"
        set_perm "$MODPATH/bin/nfqws2-arm64"    0 0 0755
        set_perm "$MODPATH/bin/amneziawg-go-arm64" 0 0 0755
        set_perm "$MODPATH/bin/awg-arm64"       0 0 0755
        set_perm "$MODPATH/bin/vtfox-arm64" 0 0 0755
        set_perm "$MODPATH/bin/hev-socks5-tproxy-arm64" 0 0 0755
        rm -f "$MODPATH/bin/vtpoke-arm"
        rm -f "$MODPATH/bin/vtrace-arm"
        rm -f "$MODPATH/bin/vtqrace-arm"
        rm -f "$MODPATH/bin/vtswap-arm"
        set_perm "$MODPATH/bin/vtpoke-arm64"    0 0 0755
        set_perm "$MODPATH/bin/vtrace-arm64"    0 0 0755
        set_perm "$MODPATH/bin/vtqrace-arm64"    0 0 0755
        set_perm "$MODPATH/bin/vtswap-arm64"    0 0 0755
        rm -f "$MODPATH/bin/vtgid-arm"
        set_perm "$MODPATH/bin/vtgid-arm64"     0 0 0755
        set_perm "$MODPATH/bin/usque-arm64"     0 0 0755
        rm -f "$MODPATH/bin/usque-arm"
        ui_print "- conntrack v1.4.8 + dnsproxy v0.87.1 + nfqws2 (zapret2) + AmneziaWG + curl 8.23.0 + vtfox + hev-socks5-tproxy 2.15.0 + usque v4.2.1, arm64"
        ;;
    arm)
        rm -f "$MODPATH/bin/conntrack-arm64" "$MODPATH/bin/dnsproxy-arm64" "$MODPATH/bin/vtfox-arm64" "$MODPATH/bin/hev-socks5-tproxy-arm64"               "$MODPATH/bin/amneziawg-go-arm64" "$MODPATH/bin/awg-arm64"
        set_perm "$MODPATH/bin/conntrack-arm" 0 0 0755
        set_perm "$MODPATH/bin/dnsproxy-arm"  0 0 0755
        rm -f "$MODPATH/bin/nfqws2-arm64"
        set_perm "$MODPATH/bin/nfqws2-arm"    0 0 0755
        set_perm "$MODPATH/bin/amneziawg-go-arm" 0 0 0755
        set_perm "$MODPATH/bin/awg-arm"       0 0 0755
        set_perm "$MODPATH/bin/vtfox-arm" 0 0 0755
        set_perm "$MODPATH/bin/hev-socks5-tproxy-arm" 0 0 0755
        rm -f "$MODPATH/bin/vtpoke-arm64"
        rm -f "$MODPATH/bin/vtrace-arm64"
        rm -f "$MODPATH/bin/vtqrace-arm64"
        rm -f "$MODPATH/bin/vtswap-arm64"
        set_perm "$MODPATH/bin/vtpoke-arm"      0 0 0755
        set_perm "$MODPATH/bin/vtrace-arm"      0 0 0755
        set_perm "$MODPATH/bin/vtqrace-arm"      0 0 0755
        set_perm "$MODPATH/bin/vtswap-arm"      0 0 0755
        rm -f "$MODPATH/bin/vtgid-arm64"
        set_perm "$MODPATH/bin/vtgid-arm"       0 0 0755
        rm -f "$MODPATH/bin/usque-arm64"
        set_perm "$MODPATH/bin/usque-arm"       0 0 0755
        ui_print "- conntrack v1.4.8 + dnsproxy v0.87.1 + nfqws2 (zapret2) + AmneziaWG + curl 8.23.0 + vtfox + hev-socks5-tproxy 2.15.0 + usque v4.2.1, armv7"
        ;;
    *)
        # неизвестная арх — оставляем оба, service.sh выберет по uname -m
        set_perm "$MODPATH/bin/conntrack-arm64" 0 0 0755
        set_perm "$MODPATH/bin/conntrack-arm"   0 0 0755
        set_perm "$MODPATH/bin/dnsproxy-arm64"  0 0 0755
        set_perm "$MODPATH/bin/dnsproxy-arm"    0 0 0755
        set_perm "$MODPATH/bin/nfqws2-arm64"    0 0 0755
        set_perm "$MODPATH/bin/nfqws2-arm"      0 0 0755
        set_perm "$MODPATH/bin/amneziawg-go-arm64" 0 0 0755
        set_perm "$MODPATH/bin/amneziawg-go-arm"   0 0 0755
        set_perm "$MODPATH/bin/awg-arm64"       0 0 0755
        set_perm "$MODPATH/bin/vtfox-arm64" 0 0 0755
        set_perm "$MODPATH/bin/hev-socks5-tproxy-arm64" 0 0 0755
        set_perm "$MODPATH/bin/awg-arm"         0 0 0755
        set_perm "$MODPATH/bin/vtfox-arm" 0 0 0755
        set_perm "$MODPATH/bin/hev-socks5-tproxy-arm" 0 0 0755
        set_perm "$MODPATH/bin/vtpoke-arm64"    0 0 0755
        set_perm "$MODPATH/bin/vtrace-arm64"    0 0 0755
        set_perm "$MODPATH/bin/vtqrace-arm64"    0 0 0755
        set_perm "$MODPATH/bin/vtswap-arm64"    0 0 0755
        set_perm "$MODPATH/bin/vtpoke-arm"      0 0 0755
        set_perm "$MODPATH/bin/vtrace-arm"      0 0 0755
        set_perm "$MODPATH/bin/vtqrace-arm"      0 0 0755
        set_perm "$MODPATH/bin/vtswap-arm"      0 0 0755
        set_perm "$MODPATH/bin/vtgid-arm64"     0 0 0755
        set_perm "$MODPATH/bin/vtgid-arm"       0 0 0755
        set_perm "$MODPATH/bin/usque-arm64"     0 0 0755
        set_perm "$MODPATH/bin/usque-arm"       0 0 0755
        ui_print "- conntrack v1.4.8 + dnsproxy v0.87.1 + nfqws2 (zapret2) + AmneziaWG + curl 8.23.0 + vtfox + hev-socks5-tproxy 2.15.0 + usque v4.2.1, arm64+armv7"
        ;;
esac
# свой curl — на прошивках без системного (Xiaomi): модуль находит его по PATH
case "$ARCH" in
    arm64) c=arm64 ;;
    arm) c=arm ;;
    *) case "$(uname -m)" in aarch64|arm64) c=arm64 ;; *) c=arm ;; esac ;;
esac
mv -f "$MODPATH/bin/curl-$c" "$MODPATH/bin/curl"
rm -f "$MODPATH/bin/curl-arm64" "$MODPATH/bin/curl-arm"
set_perm "$MODPATH/bin/curl" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh"  0 0 0755
set_perm "$MODPATH/webctl.sh"  0 0 0755
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
# lib/ — части service.sh: подключаются через ".", исполняемыми быть не должны
set_perm_recursive "$MODPATH/lib" 0 0 0755 0644
# WARP: скрипт конфигов зовёт webctl.sh через sh — исполняемость не нужна
set_perm_recursive "$MODPATH/warp" 0 0 0755 0644

# Настройки пользователя — вне папки модуля, чтобы переживали обновления.
# Существующий файл не трогаем.
CONF=/data/adb/vpn_tether.conf
if [ ! -f "$CONF" ]; then
    cat > "$CONF" <<'EOF'
# ============================================================
#  Настройки VPN Tether
#  Применяются после перезагрузки телефона.
#  Файл переживает обновления модуля.
#  Строка с # в начале — выключена (действует значение
#  по умолчанию, оно указано в ней же).
# ============================================================

# --- Свой DNS (dnsproxy) -------------------------------------
# 1 = включено: при раздаче НАПРЯМУЮ и на самом телефоне без
#     VPN DNS идёт по зашифрованному DoH: обычные сайты — через
#     dns.google, ChatGPT, Gemini, Claude и т.п. — через гео-DoH.
# 0 = выключено полностью: DNS как в старых версиях модуля.
#     Ставь 0, если dnsproxy чем-то мешает.
DNSPROXY_ENABLE=1

# DNS самого телефона через DoH, когда VPN выключен (1/0)
#DNS_PHONE=1

# Какой DoH-сервер использовать (можно несколько через пробел)
#DNS_UPSTREAMS=https://dns.google/dns-query

# Закрыть QUIC (HTTP/3) приложениям — они пойдут по обычному
# HTTPS. Помогает, когда оператор/ТСПУ режет QUIC и у приложения
# не грузится часть картинок. Пакеты через пробел, пусто = выкл.
#QUIC_BLOCK_APPS=com.avito.android

# --- Обход блокировок (zapret) --------------------------------
# Для трафика мимо VPN. Удобнее настраивать в WebUI модуля.
#ZAPRET_ENABLE=1
#ZAPRET_MODE=all
#ZAPRET2_STRATEGY=vt_soft_crck_v6_long

# --- Защита -------------------------------------------------
# Выбран режим VPN, а VPN не подключён:
# 1 = раздача на паузе (твой IP не светится)
# 0 = раздача сама переходит на "напрямую"
#KILL_SWITCH_STRICT=0

# --- Внешний вид --------------------------------------------
# Показывать текущее состояние в описании модуля (1/0)
#STATUS_IN_DESCRIPTION=1
EOF
    chmod 600 "$CONF"
    ui_print "- Создан файл настроек: $CONF"
else
    ui_print "- Настройки: $CONF (оставлены как были)"
    # Ключи прокси Opera (3.13–3.15.1 и 3.23–3.30, вырезан) и блок-подсказка 3.13: новые так называть нельзя, удалятся
    # при установке. Прочие OPERA_* остаются — это сайты, приложения и раздача Firefox VPN, что теперь вместо Opera
    awk '
        /^# --- Telegram без VPN \(прокси Opera\)/ { skip = 1 }
        skip { if ($0 ~ /^[ \t\r]*$/) skip = 0; next }
        { s = $0; sub(/^[ \t]*#?[ \t]*/, "", s); sub(/\r$/, "", s) }
        s ~ /^OPERA_(TG|SITES|API_LIST)[ \t]*=/ { next }
        $0 !~ /^[ \t]*#/ && s ~ /^OPERA_(ENGINE|COUNTRY|API_PROXY)[ \t]*=/ { next }   # закомментированное не трогаем
        { print }' "$CONF" > "$CONF.tmp" 2>/dev/null
    if [ -s "$CONF.tmp" ] && ! cmp -s "$CONF" "$CONF.tmp"; then
        cat "$CONF.tmp" > "$CONF"
        ui_print "- Устаревшие настройки Opera убраны из $CONF"
    fi
    rm -f "$CONF.tmp" /data/adb/vpn_tether_op_api.txt /data/adb/vpn_tether_op_ep
    if grep -qE "^[[:space:]]*OPERA_ENABLE[[:space:]]*=[[:space:]]*[\"']?1" "$CONF" 2>/dev/null && [ ! -f /data/adb/vpn_tether_fx/session.json ]; then
        ui_print "- ! Прокси Opera убран: у большинства операторов закрыт. Вместо него Firefox VPN, список сайтов тот же."
        ui_print "    Нужен вход Mozilla: вкладка «Выходы». Пока его нет, эти сайты идут напрямую"
    fi
    # nfqws1 вырезан (24.12): кто на нём — на nfqws2, он работает и без connbytes; строка из конфига уходит
    # как читает демон (load_user_conf): кавычки " или ', хвост после # — комментарий
    _e="^[[:space:]]*ZAPRET_ENGINE[[:space:]]*=[[:space:]]*[\"']?nfqws1[\"']?[[:space:]]*(#.*)?\$"
    if grep -qE "$_e" "$CONF" 2>/dev/null; then
        grep -vE "$_e" "$CONF" > "$CONF.tmp"
        cat "$CONF.tmp" > "$CONF"
        rm -f "$CONF.tmp"
        ui_print "- Движок обхода: nfqws1 -> nfqws2 (прежнего в модуле больше нет)"
    fi
fi
ui_print " "
ui_print "VPN Tether — что дальше:"
ui_print "- Настройки: значок модуля в KernelSU/APatch, в Magisk — приложение VPN Tether (APK в релизе на GitHub)"
ui_print "- Кнопка Action: переключить раздачу VPN / напрямую"
ui_print "- Сайты не открываются: вкладка Обход, подбор стратегии"
ui_print "- Telegram и то, что обход не берёт: вкладка «Выходы», WARP"
ui_print "- Закрытые разделы 4PDA: вкладка «Выходы», Firefox VPN"
ui_print "- Что-то сломалось: вкладка Сервис, «Отправить логи»"
ui_print "- Новости и помощь: t.me/kubarev_mods, тема на 4PDA"
ui_print " "
