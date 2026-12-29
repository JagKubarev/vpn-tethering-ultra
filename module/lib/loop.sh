# shellcheck shell=sh
# lib/loop.sh — главный цикл: handle_change, перечитывание настроек
# (reload_config), USR1, выход, monitor_loop.
# Часть демона service.sh: подключается из него через ".", сам не запускается.
# Настройки (USER CONFIG) и общие переменные — в service.sh.

handle_change() {
    local now=$(date +%s)
    local ack_token=""

    # Тоггл из action.sh. Обрабатываем здесь, а не в trap: trap может
    # сработать посреди apply_state, и "FORCE_UPDATE=0" после него терял сигнал.
    if [ "$USR1_PENDING" -eq 1 ]; then
        USR1_PENDING=0
        local _force=1
        if [ -f "$RELOAD_FILE" ]; then
            rm -f "$RELOAD_FILE"
            reload_config
            [ "$RELOAD_NEED_REBUILD" = "1" ] || _force=0
        fi
        refresh_vpn_target
        FORCE_UPDATE=$_force
        ack_token=$(cat "$REQ_FILE" 2>/dev/null)
        [ -z "$ack_token" ] && ack_token="noreq"
    fi

    # с ack_token — не выходить: токен локальный, ack потерялся бы
    [ "$FORCE_UPDATE" -eq 0 ] && [ -z "$ack_token" ] && [ $((now - LAST_HANDLE_TS)) -lt $DEBOUNCE_SECS ] && { _NEED_UPDATE=1; return 0; }

    LAST_HANDLE_TS=$now
    IP_RULE_CACHE=$($ip rule show 2>/dev/null)

    if [ "$LAST_VPN_ACTIVE" = "false" ] || ! $ip link show "$TUN_NAME" >/dev/null 2>&1; then
        local new_tun=$(detect_tun_name)
        [ "$new_tun" != "$TUN_NAME" ] && { log "TUN: $TUN_NAME → $new_tun"; TUN_NAME="$new_tun"; ORIGINAL_TUN_MTU=""; }
    fi

    local current_wan=$(get_wan_iface)
    local current_wan_ip=""
    local current_gw=""

    if [ -n "$current_wan" ]; then
        current_wan_ip=$($ip -4 addr show "$current_wan" 2>/dev/null | \
            awk '/inet / {print $2; exit}' | cut -d'/' -f1)
        current_gw=$($ip route get 1.1.1.1 oif "$current_wan" 2>/dev/null | \
            awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}')
    fi

    local net_diff=false
    if [ -z "$current_wan" ]; then
        # WAN временно отсутствует (мобилка моргнула). Раньше это считалось
        # "сменой сети": net_diff=true, а LAST_WAN_IFACE не обновлялся (он
        # пишется только при непустом значении) — и модуль долбил полный
        # teardown+rebuild каждые ~12 секунд подряд (см. лог 01:09:27-01:10:04).
        # Каждая такая пересборка = окно, в котором клиент шёл напрямую.
        if [ "$WAN_DOWN_LOGGED" -eq 0 ]; then
            log "WAN пропал (был $LAST_WAN_IFACE), держу текущее состояние"
            WAN_DOWN_LOGGED=1
        fi
    else
        if [ "$WAN_DOWN_LOGGED" -eq 1 ]; then
            WAN_DOWN_LOGGED=0
            log "WAN вернулся: $current_wan"
            net_diff=true
        fi
        if [ -n "$LAST_WAN_IFACE" ]; then
            [ "$current_wan" != "$LAST_WAN_IFACE" ] && net_diff=true
            [ -n "$current_wan_ip" ] && [ -n "$LAST_WAN_IP" ] && \
                [ "$current_wan_ip" != "$LAST_WAN_IP" ] && net_diff=true
            [ -n "$current_gw" ] && [ -n "$LAST_WAN_GW" ] && \
                [ "$current_gw" != "$LAST_WAN_GW" ] && net_diff=true
        fi
    fi

    if $net_diff && { [ "$VPN_TETHER_MODE" = "on" ] || [ "$VPN_TETHER_MODE" = "blocked" ]; }; then
        # VPN-режим от WAN не зависит: маршрут — в таблицу tun, NAT — в tun.
        # Раньше тут был flush conntrack (обрыв всех соединений клиентов) +
        # FORCE_UPDATE (полная пересборка с hard-окном) на КАЖДЫЙ переход
        # Wi-Fi <-> мобилка. Смену tun (реконнект VPN) ловит apply_state.
        log "Network change (VPN mode, без пересборки): iface=$LAST_WAN_IFACE→$current_wan ip=$LAST_WAN_IP→$current_wan_ip"
        yt_front_netchg   # отказы и волна YouTube — прошлого адреса
        ipwave_reset
        $ip route flush cache 2>/dev/null || true
        VPN_DNS_CACHE=""
        VPN_DNS_CACHE_TIME=0
    elif $net_diff; then
        log "Network change: iface=$LAST_WAN_IFACE→$current_wan ip=$LAST_WAN_IP→$current_wan_ip gw=$LAST_WAN_GW→$current_gw"
        # WARP: проверить туннель на новой сети сразу, молчит — перезапуск без
        # «трёх промахов» (warp_reconcile). «Плохие» конфиги, пул и пауза
        # прошлой сети к этой не относятся
        WARP_CHECK_TS=0; WARP_NETCHG=1; WARP_BAD=""; WARP_EP_FULL=0; WARP_RETRY_TS=0
        WARP_FX_HUP=1; [ -n "$WARP_CT_HELD" ] || warp_ct_reset
        warp_x4_reset
        OPERA_NETCHG=1   # и Firefox VPN: его сервер на новой сети может быть закрыт (lib/opera.sh)
        # MASQUE на запасном варианте (UDP 443 и др.) — вердикт прошлой сети: здесь снова с выбранного порта. 04.12: запасной
        # держался до «Применить» или перезапуска демона, и на YOTA MASQUE ездил по UDP 443 (днём там полка 2,5 Мбит/с)
        if [ "$WARP_MQ_IDX" -gt 0 ]; then
            WARP_MQ_IDX=0
            [ "$WARP_CUR" = "$WARP_MQ_NAME" ] && [ "$WARP_STATE" != off ] && \
                { warp_down "сменилась сеть — MASQUE снова с выбранного порта"; warp_set_state off ""; }
        fi
        # MASQUE на российской площадке или AmneziaWG вместо него (WARP_MQ_RU) — вердикт прошлой сети: здесь снова MASQUE.
        # Живой MASQUE соединение переносит на новую сеть вместе с площадкой (06.12: поднят на DOM.ru — DME, на YOTA остался
        # DME), поэтому на российской — заново. Только в другой сети: «WAN вернулся» той же — та же площадка, а сброс снимал бы
        # рабочий AmneziaWG ради MASQUE, который опять увидит DME. Сеть узнана (NET_KEY) — сбрасывает net_identity_reconcile:
        # на YOTA после обрыва и интерфейс, и шлюз новые (09–10.12: rmnet_data1 -> 2 -> 5). Не узнана — по интерфейсу и шлюзу
        if [ -z "$NET_KEY" ] && { [ "$current_wan" != "$LAST_WAN_IFACE" ] || \
            { [ -n "$current_gw" ] && [ -n "$LAST_WAN_GW" ] && [ "$current_gw" != "$LAST_WAN_GW" ]; }; }; then
            warp_mq_ru_reset "сменилась сеть"
        fi
        # та же wlan0, другая сеть (19.11, Redmi: Domru4 -> TP-Link): route_id не менялся (до 03.12 — без адреса), и проверка гео-DoH
        # без отметки шла через 21 с, на медленной новой сети признала живой гео молчащим. Отметка — минута тишины
        dns_route_changed
        # «TCP напрямую мёртв» — вердикт прошлой сети: здесь проверить заново
        warp_td_off "сменилась сеть"; WARP_TD_LAST=0; WARP_TD_HITS=0; WARP_TD_LNOTE=""
        yt_front_netchg   # отказы и волна YouTube — прошлого адреса
        ipwave_reset
        flush_conntrack
        $ip route flush cache 2>/dev/null || true
        ndc resolver flushdefaultif 2>/dev/null || true
        VPN_DNS_CACHE=""
        VPN_DNS_CACHE_TIME=0

        local wait_count=0
        while [ $wait_count -lt 4 ]; do
            sleep 2
            local new_ip=$($ip -4 addr show "$current_wan" 2>/dev/null | \
                awk '/inet / {print $2; exit}' | cut -d'/' -f1)
            if [ -n "$new_ip" ]; then
                current_wan_ip="$new_ip"
                break
            fi
            wait_count=$((wait_count + 1))
        done

        FORCE_UPDATE=1
    fi

    [ -n "$current_wan" ] && LAST_WAN_IFACE="$current_wan"
    [ -n "$current_wan_ip" ] && LAST_WAN_IP="$current_wan_ip"
    [ -n "$current_gw" ] && LAST_WAN_GW="$current_gw"
    [ -z "$LAST_WAN_IFACE" ] && LAST_WAN_IFACE="$current_wan"
    # В VPN-режиме смена сети обходится без пересборки -> update_status не
    # звался, и в status оставался старый wan= (WebUI-проверки шли через
    # интерфейс без адреса). Обновляем статус на любой смене сети.
    # Другая сеть -> zapret_reconcile пересчитает её имя и стратегию
    $net_diff && NET_ID_FORCE=1
    $net_diff && phone_status_refresh
    $net_diff && wan_exit_probe

    local tun_idx=$(read_table_index "$TUN_NAME")
    refresh_tether_ifaces
    # дальше правила меняются (setup_*), кэш ip rule больше не верен
    IP_RULE_CACHE=""
    local tether_ifaces="$TETHER_NOW"
    
    if [ -z "$tether_ifaces" ]; then
        EMPTY_IFACE_DELAY=$((EMPTY_IFACE_DELAY + 1))
        # Было: [ $((now % 10)) -ne 0 ] && return 0
        # now — это epoch-секунды, а цикл спит по 2с. Стоит фазе сползти на
        # нечётную (ping с timeout 3 это делает регулярно) — now%10 никогда
        # не станет нулём, и apply_state не вызывается ВООБЩЕ. Считаем итерации.
        if [ $EMPTY_IFACE_DELAY -gt 5 ] && [ "$FORCE_UPDATE" -eq 0 ] && [ -z "$ack_token" ]; then
            [ $((EMPTY_IFACE_DELAY % 5)) -ne 0 ] && return 0
        fi
    else
        EMPTY_IFACE_DELAY=0
    fi

    # Watchdog: правила могли снести снаружи (netd/TetheringService при
    # реконнекте клиента). Модуль этого не видел — LAST_* не менялись,
    # apply_state ничего не делал, а клиент тем временем шёл напрямую.
    if [ "$FORCE_UPDATE" -eq 0 ] && [ "$VPN_TETHER_MODE" = "on" ]; then
        WATCHDOG_TICK=$((WATCHDOG_TICK + 1))
        # каждую итерацию (~2с): проверка дешёвая, а окно "netd снёс и маршрут,
        # и guard" = время до проверки (тест: снесли оба — до ~6с при -ge 3)
        if [ $WATCHDOG_TICK -ge 1 ]; then
            WATCHDOG_TICK=0
            verify_active_rules || {
                log "WATCHDOG: пересобираю правила VPN"
                guard_apply hard $tether_ifaces
                FORCE_UPDATE=1
            }
        fi
    elif [ "$FORCE_UPDATE" -eq 0 ] && [ "$VPN_TETHER_MODE" = "blocked" ] && [ "$KILL_SWITCH" = "1" ]; then
        # В blocked вся защита — это guard; netd мог перетряхнуть FORWARD
        $iptables -C FORWARD -j "$CHAIN_GUARD" 2>/dev/null || {
            log "WATCHDOG: guard в blocked пропал, ставлю заново"
            guard_apply hard $tether_ifaces
        }
        guard_v6_check
    fi

    apply_state "$tun_idx" $tether_ifaces || log "ERROR: apply_state failed"

    dns_watchdog

    FORCE_UPDATE=0

    local pending=0
    [ "$_NEED_UPDATE" -eq 1 ] && pending=1
    _NEED_UPDATE=0

    if [ "$pending" -eq 1 ]; then
        log "Pending update..."
        sleep 1
        LAST_HANDLE_TS=0
        tun_idx=$(read_table_index "$TUN_NAME")
        refresh_tether_ifaces
        tether_ifaces="$TETHER_NOW"
        apply_state "$tun_idx" $tether_ifaces || log "ERROR: apply_state failed"
        FORCE_UPDATE=0
    fi

    # Подтверждаем action.sh, что тоггл отработан и статус актуален
    if [ -n "$ack_token" ]; then
        echo "$ack_token" > "$ACK_FILE" 2>/dev/null
        log "Toggle done (ack $ack_token)"
    fi
    return 0
}

# Перечитать vpn_tether.conf без перезагрузки (кнопка "Применить" в WebUI).
# Зовётся из handle_change перед полной пересборкой (FORCE_UPDATE): здесь
# только сбрасываем то, что пересборка сама не переставит, — DNS-состояние,
# DNS телефона, QUIC, kill-switch при выключении, описание модуля.
# Группы настроек для reload_config: что пересобирать при смене.
# DNS и kill-switch живут в правилах раздачи -> полная пересборка (с ней —
# сброс соединений клиентов). zapret, QUIC приложений и прочее — точечно:
# 20.10 каждое "Применить" (переключение zapret) рвало все соединения
# ноутбука и перезапускало dnsproxy с пустым кэшем.
CONF_GRP_DNS="DNSPROXY_ENABLE DNS_DIRECT DNS_VPN DNS_PHONE DNS_UPSTREAMS DNS_FALLBACKS DNS_GEO_UPSTREAMS DNS_GEO_DOMAINS DNS_GEO_STRICT DNS_GEO_MODE DNS_GEO_AUTO DNS_VPN_UPSTREAMS DNS_BOOTSTRAP DNS_META_EU DNS_META_ECS DNS_META_UPSTREAMS DNS_RU"
CONF_GRP_KS="KILL_SWITCH KILL_SWITCH_STRICT"
CONF_GRP_QUIC="QUIC_BLOCK_APPS QUIC_BLOCK_YT QUIC_YT_FAKE"
CONF_GRP_STEALTH="TETHER_STEALTH TETHER_TTL_STRICT TETHER_TTL_FIX"
CONF_GRP_WARP="WARP_ENABLE WARP_CONF WARP_I1 WARP_ENGINE WARP_COUNTRY"
# имя и HTTP/2 MASQUE — в подписи WARP только при WARP_ENGINE=masque (reload_config): AmneziaWG они не касаются
CONF_GRP_OPERA="OPERA_ENABLE OPERA_DOMAINS OPERA_TELEGRAM OPERA_GOOGLE OPERA_APPS OPERA_PHONE OPERA_TETHER OPERA_ALL_PHONE OPERA_ALL_TETHER OPERA_ALL_RU WARP_ALL_EXCL"
CONF_GRP_WARPR="WARP_GOOGLE WARP_TELEGRAM WARP_APPS WARP_DOMAINS WARP_PHONE WARP_TETHER WARP_ALL_PHONE WARP_ALL_TETHER WARP_ALL_RU WARP_ALL_EXCL"
CONF_GRP_ZAPRET="DNS_VIA_ZAPRET ZAPRET_ENABLE ZAPRET2_STRATEGY ZAPRET2_ARGS ZAPRET2_FAKE_SNI ZAPRET_MODE ZAPRET_PHONE ZAPRET_EXCL_APPS ZAPRET_QUIC_BLOCK ZAPRET_QUIC_FAKE ZAPRET_PER_NET YT_GGC_BLOCK YT_DEAD_FAILFAST YT_WSSIZE_RAMP YT_RAMP_REQ"
_conf_grp_sig() {   # $1 = имя переменной-результата, дальше ключи
    local _v="$1" _k _o=""; shift
    for _k in "$@"; do eval "_o=\"\$_o|\$$_k\""; done
    eval "$_v=\"\$_o\""
}
RELOAD_NEED_REBUILD=1

reload_config() {
    local old_ks="$KILL_SWITCH" s_dns0 s_ks0 s_quic0 s_zap0 s_dns1 s_ks1 s_quic1 s_zap1 s_st0 s_st1 s_wp0 s_wp1 s_op0 s_op1 s_wr0 s_wr1 what=""
    _conf_grp_sig s_dns0 $CONF_GRP_DNS
    _conf_grp_sig s_ks0 $CONF_GRP_KS
    _conf_grp_sig s_quic0 $CONF_GRP_QUIC
    _conf_grp_sig s_zap0 $CONF_GRP_ZAPRET
    # DoH через обход: имена DoH — в профиле nfqws (zapret_doh_targets), собирается при его запуске. Сменился список
    # DNS — обход заново, иначе новые DoH до перезапуска шли бы общей стратегией (18.11)
    # набор, не порядок: ▲▼ в списке DNS обход не меняет (ревью 18.11)
    [ "$DNS_VIA_ZAPRET" = 1 ] && s_zap0="$s_zap0|$(zapret_doh_targets | tr ',|' '\n\n' | sort | tr '\n' ' ')"
    _conf_grp_sig s_st0 $CONF_GRP_STEALTH
    _conf_grp_sig s_op0 $CONF_GRP_OPERA
    _conf_grp_sig s_wp0 $CONF_GRP_WARP
    _conf_grp_sig s_wr0 $CONF_GRP_WARPR
    local s_wm0="$WARP_MASQUE_SNI|$WARP_MASQUE_H2|$WARP_MASQUE_PORT"
    local s_pause0="$VT_PAUSE" s_tgw0="$WARP_ENABLE$WARP_TELEGRAM" s_api0="$OPERA_FX_COUNTRY|$OPERA_FX_QUIC" s_wc0="$WARP_CHAIN" s_fx0="$(warp_fx_on && echo "$WARP_CHAIN|$OPERA_FX_COUNTRY|$OPERA_FX_QUIC")" s_fx1 s_wcs0="$WARP_CHAIN_SKIP|$WARP_CHAIN_SKIP_TG" s_wk0="$WARP_STRICT|$WARP_STICK" s_up0="$WARP_UP_MBIT|$WARP_UP_CHAIN_MBIT" s_td0="$WARP_TCPDEAD|$WARP_WL" s_dom0="$WARP_DOMAINS"
    conf_restore_defaults
    USER_CONF_NOTE=""
    load_user_conf
    conf_apply_overrides
    # срок малого окна (YT_RAMP_HOURS) мог смениться — список стоек пересчитать на ближайшем такте, а не через 5 мин
    YT_RAMP_TS=0
    RU_BAD=0; WARP_SHAPE_BAD=0
    DNSPROXY_BIN="$DNSPROXY_BIN_FOUND"
    [ "$DNSPROXY_ENABLE" = "1" ] || DNSPROXY_BIN=""
    _conf_grp_sig s_dns1 $CONF_GRP_DNS
    _conf_grp_sig s_ks1 $CONF_GRP_KS
    _conf_grp_sig s_quic1 $CONF_GRP_QUIC
    _conf_grp_sig s_zap1 $CONF_GRP_ZAPRET
    [ "$DNS_VIA_ZAPRET" = 1 ] && s_zap1="$s_zap1|$(zapret_doh_targets | tr ',|' '\n\n' | sort | tr '\n' ' ')"
    _conf_grp_sig s_st1 $CONF_GRP_STEALTH
    _conf_grp_sig s_op1 $CONF_GRP_OPERA
    # прокси не трогаем: выключение и новые правила — в opera_reconcile
    # прошлые адреса — тоже: иначе убранный сайт шёл бы через Firefox VPN ещё 10 минут
    [ "$s_op0" != "$s_op1" ] && { OPERA_DOM_TS=0; OPERA_APP_TS=0; OPERA_NOSUPPORT=0; OPERA_DOM_LAST=""; OPERA_DOM_FLAST=""; }
    # страна и протокол — аргументы vtfox: новое заработает только с новым запуском
    [ "$s_api0" != "$OPERA_FX_COUNTRY|$OPERA_FX_QUIC" ] && [ "$OPERA_STATE" != "off" ] && { log "$OPERA_TAG: сменилась страна или протокол, перезапускаю"; opera_down quiet; }
    _conf_grp_sig s_wp1 $CONF_GRP_WARP
    { [ "$WARP_ENGINE" = masque ] || [ "$WARP_MQ_FB" = 1 ]; } && [ "$s_wm0" != "$WARP_MASQUE_SNI|$WARP_MASQUE_H2|$WARP_MASQUE_PORT" ] && s_wp1="$s_wp1|masque"
    # свой сервер через Firefox VPN (WARP_VIA_FX) включён, выключен, сменён сервер или страна — туннель заново
    s_fx1="$(warp_fx_on && echo "$WARP_CHAIN|$OPERA_FX_COUNTRY|$OPERA_FX_QUIC")"
    [ "$s_fx0" != "$s_fx1" ] && { s_wp1="$s_wp1|fx"; warp_fx_down; }
    warp_ct_reset; warp_x4_reset; WARP_FX_HOLD=""   # «Применить» — человек просит попробовать снова
    _conf_grp_sig s_wr1 $CONF_GRP_WARPR
    RELOAD_NEED_REBUILD=0
    [ "$s_dns0" != "$s_dns1" ] && { what="$what DNS"; RELOAD_NEED_REBUILD=1; }
    [ "$s_ks0" != "$s_ks1" ] && { what="$what kill-switch"; RELOAD_NEED_REBUILD=1; }
    [ "$s_quic0" != "$s_quic1" ] && what="$what QUIC-приложений"
    [ "$s_zap0" != "$s_zap1" ] && what="$what zapret"
    [ "$s_st0" != "$s_st1" ] && what="$what скрытие-раздачи"
    [ "$s_wp0" != "$s_wp1" ] && what="$what WARP"
    [ "$s_wr0" != "$s_wr1" ] && what="$what что-идёт-в-WARP"
    [ "$s_wc0" != "$WARP_CHAIN" ] && what="$what свой-сервер-после-WARP"
    [ "$s_wcs0" != "$WARP_CHAIN_SKIP|$WARP_CHAIN_SKIP_TG" ] && what="$what мимо-своего-сервера"
    [ "$s_wk0" != "$WARP_STRICT|$WARP_STICK" ] && what="$what блок-WARP/не-менять-сервер"
    [ "$s_td0" != "$WARP_TCPDEAD|$WARP_WL" ] && what="$what всё-через-WARP-при-мёртвом-TCP/белых-списках"
    [ "$s_up0" != "$WARP_UP_MBIT|$WARP_UP_CHAIN_MBIT" ] && what="$what потолок-отдачи-WARP"
    [ "$s_api0" != "$OPERA_FX_COUNTRY|$OPERA_FX_QUIC" ] && what="$what Firefox VPN"
    [ "$s_pause0" != "$VT_PAUSE" ] && { [ "$VT_PAUSE" = 1 ] && what=" ПАУЗА МОДУЛЯ (обход, DNS, WARP, Firefox VPN, QUIC приложений — выкл.):$what" || what=" пауза снята:$what"; }
    log "Настройки перечитаны:${USER_CONF_NOTE:- (всё по умолчанию)}"
    log "Применяю:${what:- ничего не поменялось}$([ "$RELOAD_NEED_REBUILD" = 1 ] && echo ' — пересборка правил раздачи' || echo ' — без пересборки раздачи')"
    log "Config: DNSPROXY=$DNSPROXY_ENABLE KILL_SWITCH=$KILL_SWITCH STRICT=$KILL_SWITCH_STRICT DNS_DIRECT=$DNS_DIRECT DNS_VPN=$DNS_VPN DNS_PHONE=$DNS_PHONE UPSTREAMS=[$DNS_UPSTREAMS] QUIC_BLOCK=[$QUIC_BLOCK_APPS]/yt=$QUIC_BLOCK_YT/fake=$QUIC_YT_FAKE ZAPRET=$ZAPRET_ENABLE/$ZAPRET_MODE/$ZAPRET2_STRATEGY/phone=$ZAPRET_PHONE/quic=$ZAPRET_QUIC_BLOCK/qfake=$ZAPRET_QUIC_FAKE/per_net=$ZAPRET_PER_NET META_EU=$DNS_META_EU/$DNS_META_ECS HEALTH=${DNS_HEALTH_INTERVAL}/${DNS_HEALTH_RECOVER}s"

    if [ "$s_dns0" != "$s_dns1" ]; then
        # DNS: всё с нуля — пересборка поставит заново под новые настройки
        if [ "$PHONE_DNS_ON" = "1" ]; then phone_dns_rules_off; fi
        PHONE_DNS_ON=0
        PHONE_DNS_RETRY=0
        PHONE_VPN_SEEN=""
        PHONE_VPN_STABLE=""
        dnsproxy_stop
        dnsproxy_port_guard_down
        DNSPROXY_SIG=""
        DNSPROXY_STARTED_ROUTE=""
        DNS_STATE=""
        DNS_DEGRADED=0
        DNS_ALT_UPS=""; DNS_ALT_SCAN_DEAD=0
        DNS_GEO_ACT=""
        DNS_GEO_OFF=0
        DNS_GEO_BAD=""
        DNS_GEO_MFAIL_U=""; DNS_GEO_MFAILS=0; DNS_GEO_AUTO_NEXT=0
        DNS_GEO_AI_LAST=0
        DNS_FAST_RECHECK=0
        DNS_FAIL_SIG=""
        DNS_HEALTH_LAST=0
        DNS_ROUTE_CHANGED_TS=$(date +%s)
    fi
    # hosts веб-Telegram (dnsproxy_start) зависит от WARP_ENABLE/WARP_TELEGRAM,
    # а их нет в сигнатуре dnsproxy: без перезапуска подмена встала бы (или
    # снялась) только при следующем (ревью 30.10). DNS сброшен выше — SIG пуст, no-op
    [ "$s_tgw0" != "$WARP_ENABLE$WARP_TELEGRAM" ] && \
        case "$DNSPROXY_SIG" in "direct-doh|"*) dnsproxy_restart "веб-Telegram через WARP" ;; esac

    # guard_apply при KILL_SWITCH=0 ничего не делает — старый guard остался бы
    [ "$old_ks" = "1" ] && [ "$KILL_SWITCH" != "1" ] && guard_down

    if [ "$s_quic0" != "$s_quic1" ]; then
        quic_block_down
        quic_block_apply
        # QUIC_YT_FAKE/QUIC_BLOCK_YT меняют аргументы nfqws (профиль UDP) —
        # пересчитать в следующем такте, а не через ~30 с
        ZAPRET_NET_DIRTY=1
    fi

    [ "$s_st0" != "$s_st1" ] && stealth_apply

    if [ "$s_wp0" != "$s_wp1" ]; then
        # WARP: снять, сторож поднимет заново с новым конфигом (~2с)
        warp_down "настройки"
        [ -n "$s_fx1" ] || warp_fx_down   # подключался ради прежней страны WARP
        WARP_BAD=""; WARP_EP_FULL=0; WARP_RETRY_TS=0; WARP_ENSURE_DONE=0; WARP_MQ_IDX=0; WARP_MQ_RU=0; WARP_MQ_FB=0
        warp_set_state off ""
    fi
    if [ "$s_wc0" != "$WARP_CHAIN" ]; then
        # свой сервер после WARP: сам WARP не трогаем — снять цепочку, сторож поднимет заново (ревью 25.11: в группе
        # WARP кнопка «После WARP» переподключала весь туннель). Цепочкой стал конфиг, на котором сейчас поднят
        # WARP, — его WARP-ом больше не берут: WARP заново, на Cloudflare
        warp_chain_down "настройки"
        WARP_CH_STATE=off; WARP_CH_NOTE=""; WARP_CH_WAIT=$WARP_CH_RETRY; WARP_CH_QUICK=0; WARP_CH_RETRY_TS=0
        if [ -n "$WARP_CHAIN" ] && [ "$WARP_CUR" = "$WARP_CHAIN" ]; then
            warp_down "конфиг стал своим сервером после WARP"; WARP_BAD=""; WARP_RETRY_TS=0; warp_set_state off ""
        fi
        phone_status_refresh
    fi
    # мимо своего сервера: цепочку не трогаем — правила по uid заново, соединения приложений из старого и нового
    # списка — закрыть (открытые через другой выход молча висели бы до тайм-аута, как при смене пути у групп).
    # Цепочка сменилась или правила не стоят (WARP не поднят) — их выставит warp_chain_reconcile
    if [ "$s_wcs0" != "$WARP_CHAIN_SKIP|$WARP_CHAIN_SKIP_TG" ] && [ "$s_wc0" = "$WARP_CHAIN" ] && [ -n "$WARP_CH_SKIP_ON" ]; then
        local _wu="$WARP_APP_UIDS" _wn _wp _wt=""
        warp_chain_skip_set
        _wn=0
        if [ "${s_wcs0%"|"*}" != "$WARP_CHAIN_SKIP" ]; then
            WARP_APP_UIDS=$(for _wp in ${s_wcs0%"|"*} $WARP_CHAIN_SKIP; do pkg_uid "$_wp"; done | sort -u | tr '\n' ' ')
            _wn=$(warp_kill_app_sockets); WARP_APP_UIDS="$_wu"
        fi
        # сети Telegram: путь сменился и у раздачи, и у сокетов телефона к ним
        if [ "${s_wcs0##*"|"}" != "$WARP_CHAIN_SKIP_TG" ] && [ "$WARP_TELEGRAM" = 1 ]; then
            _wt=$(warp_drop_tether_ct "$(warp_tg4)")
            warp_kill_sockets "Telegram мимо своего сервера" "$(warp_tg4)" -
        fi
        log "WARP: мимо своего сервера — ${WARP_CHAIN_SKIP:-никого}$([ "$(warp_chain_skip_tg)" = 1 ] && echo ', сети Telegram (и раздача)'); закрыто соединений этих приложений: $_wn${_wt:+, раздачи к Telegram: $_wt} — переподключатся сразу"
    fi
    # блок и «не менять сервер»: туннель не трогаем — правила запрета выставит сторож (warp_block_set), а «плохие»
    # с нуля, чтобы основной при «не менять» брался сразу
    [ "$s_wk0" != "$WARP_STRICT|$WARP_STICK" ] && WARP_BAD=""
    # «всё через WARP» включили (кнопка подсказки в WebUI) — проверить в этом же круге, а не через минуту
    [ "$s_td0" != "$WARP_TCPDEAD|$WARP_WL" ] && WARP_TD_LAST=0
    if [ "$s_wr0" != "$s_wr1" ]; then
        # группы: туннель не трогаем, правила пересоберёт сторож (~2с)
        WARP_RT_SIG=""; WARP_DOM_TS=0; WARP_DOM_IPS=""; WARP_APP_TS=0
        # список сайтов другой — забыть и накопленные адреса: убранный сайт ходил бы в WARP до перезапуска демона
        [ "$s_dom0" = "$WARP_DOMAINS" ] || { WARP_DOM_LAST=""; WARP_DOM_LEARN=""; }
    fi

    if [ "$s_zap0" != "$s_zap1" ]; then
        # zapret: снять всё, цикл поднимет заново под новые настройки (~2с)
        zapret_down
        NET_ID_FORCE=1
        ZAPRET2_NET_BAD=""
    fi

    [ "$STATUS_IN_DESCRIPTION" = "1" ] || set_description "$MODULE_DESC_DEFAULT"
    phone_status_refresh
}

# Только помечаем: вся работа — в handle_change, в основном потоке цикла
handle_usr1() {
    USR1_PENDING=1
    LAST_HANDLE_TS=0
    if [ -f "$RELOAD_FILE" ]; then log "Сигнал: применить настройки (WebUI)"; else log "Toggle signal received"; fi
}

cleanup_on_exit() {
    local keep=""
    log "Exiting, cleaning up..."
    # перезапуск (webctl restart): до правил нового демона ~10 с. Раздача через VPN или под запретом — kill-switch остаётся
    # закрытым (27.12, 13T: без него клиент 9 с ходил напрямую при включённом VPN), раздача напрямую — закрыт её DNS, иначе он
    # уходил бы оператору. Снимет новый демон: setup_direct_rules, setup_vpn_rules
    if restart_flag_fresh; then
        # shellcheck disable=SC2086
        if [ "$GUARD_STATE" != none ]; then keep=1; guard_apply hard $LAST_TETHER_IFACES
        elif [ -n "$LAST_TETHER_IFACES" ]; then keep=1; dns_hold_on $LAST_TETHER_IFACES; fi
    fi
    cleanup_all_rules
    [ -n "$keep" ] && guard_left_v6   # насовсем — guard снимется ниже, и запрет IPv6 раздачи остался бы один
    # перезапуск (webctl restart): перенаправление DNS телефона на dnsproxy не снимаем — новый демон его подхватит.
    # Пока dnsproxy нет (~10 с), запросы получают отказ, а не уходят оператору: 26.11 на 13T за перезапуск DNS
    # телефона 12–14 с ходил к YOTA (Android кэширует настоящие адреса закрытых и гео-имён на их TTL)
    restart_flag_fresh || phone_dns_rules_off
    PHONE_DNS_ON=0
    # zapret_down зовёт quic_block_apply — снимать QUIC после него, иначе REJECT остаётся
    zapret_down
    quic_block_down
    yt_hold_off
    stealth_off
    dnsproxy_stop
    dnsproxy_exempt_down   # dnsproxy_stop его больше не снимает (группа — и у WARP)
    dnsproxy_port_guard_down
    [ -n "$keep" ] || { dns_hold_off; guard_down; }
    restore_hw_offload
    block_down
    warp_down "выход"
    warp_fx_down
    opera_down quiet
    ru_off
    adg_apps_sync off
    # в конце: zapret_down -> phone_status_refresh -> update_status писал
    # описание заново («Раздача через VPN…» после выхода демона)
    [ "$STATUS_IN_DESCRIPTION" = "1" ] && set_description "$MODULE_DESC_DEFAULT"
    rm -f "$PID_FILE" "$RULES_FILE"
    rm -f "$PID_LOCK/pid"
    rmdir "$PID_LOCK" 2>/dev/null || rm -rf "$PID_LOCK" 2>/dev/null
    # Без exit trap возвращался в while true: цикл жил дальше и через 2с
    # заново ставил правила, которые только что снесли.
    exit 0
}

# VPN поднялся посреди круга. После старта первый круг идёт ~25 с (запуск обхода, WARP, Firefox VPN), и до следующего
# handle_change раздача ходила напрямую при включённом VPN (27.12, 13T: 10 с). Зовётся между долгими шагами: туннель с адресом
# есть, а правила ещё «напрямую» — сразу закрыть раздачу и вернуть 0: круг начнётся заново, правила VPN поставит handle_change.
# VPN_TETHER_MODE=retry: туннель успел пропасть — apply_state пересоберёт «напрямую» и снимет запрет. Каждый туннель
# (ifindex) — один раз: root-tun без таблицы netd apply_state за VPN не считает, и круг начинался бы заново без конца
VPN_EARLY=0
VPN_EARLY_IDX=""
vpn_early() {
    local d t i
    [ "$VPN_EARLY" = 1 ] && return 0
    [ "$LAST_VPN_ACTIVE" = false ] && [ -n "$LAST_TETHER_IFACES" ] && is_vpn_tether_enabled || return 1
    for d in /sys/class/net/tun[0-9]* /sys/class/net/wg* /sys/class/net/awg* /sys/class/net/vpn*; do
        [ -r "$d/ifindex" ] || continue
        t="${d##*/}"; i=""
        read -r i < "$d/ifindex"
        case " $VPN_EARLY_IDX " in *" $i "*) continue ;; esac
        # строки netd ещё нет — туннель только поднимается, посмотрим на следующем шаге
        grep -q " $t\$" /data/misc/net/rt_tables 2>/dev/null || continue
        $ip addr show "$t" 2>/dev/null | grep -q "inet " || continue
        VPN_EARLY_IDX="$VPN_EARLY_IDX $i"
        log "VPN поднялся посреди круга ($t) — закрываю раздачу до его правил"
        # shellcheck disable=SC2086
        guard_apply hard $LAST_TETHER_IFACES
        VPN_TETHER_MODE="retry"
        LAST_HANDLE_TS=0
        VPN_EARLY=1
        return 0
    done
    return 1
}

monitor_loop() {
    trap 'handle_usr1' USR1
    trap 'cleanup_on_exit' TERM INT

    set +e
    log "Adaptive monitor started (RTT threshold: ${RTT_THRESHOLD_STABLE}ms, hysteresis: 2 checks)"
    local _loop_count=0
    while true; do
        # sleep в фоне + wait: wait прерывается сигналом, и тоггл
        # обрабатывается сразу, а не после окончания sleep
        if [ "$USR1_PENDING" -eq 0 ]; then
            if [ "$YT_DEAD_MODE" = retry ]; then
                # nfqws2 (повтор, YT_RETRY_AFTER): посередине паузы — ещё один просмотр
                # видеосоединений: круг 2–3 с, и застрявшее иначе ждало бы его целиком
                sleep 1 &
                wait $! 2>/dev/null
                [ "$USR1_PENDING" -eq 0 ] && yt_dead_scan
                if [ "$USR1_PENDING" -eq 0 ]; then
                    sleep 1 &
                    wait $! 2>/dev/null
                fi
            else
                sleep 2 &
                wait $! 2>/dev/null
            fi
        fi
        VPN_EARLY=0
        handle_change || log "ERROR: handle_change failed, continuing anyway"
        # отдельно от handle_change: тот рано выходит, когда хотспот выключен
        phone_dns_reconcile
        # WebUI: сбросить кэш DNS (webctl dnsflush ждёт, пока файл исчезнет)
        if [ -f "$DNS_FLUSH_FILE" ]; then
            dnsproxy_flush "кнопка в WebUI" || log "DNS: сброс кэша — dnsproxy сейчас не запущен"
            rm -f "$DNS_FLUSH_FILE"
        fi
        dns_health
        vpn_early && continue
        dns_geo_check
        dns_geo_map_check
        vpn_early && continue
        [ $((_loop_count % 15)) -eq 9 ] && dns_geo_auto_check
        [ $((_loop_count % 15)) -eq 0 ] && quic_block_apply
        [ $((_loop_count % 15)) -eq 7 ] && meta_eu_watchdog
        [ $((_loop_count % 15)) -eq 3 ] && stealth_reconcile
        # чужая NFQUEUE (nfqttl и подобные): модули стартуют параллельно — раз в ~5 мин
        [ $((_loop_count % 150)) -eq 5 ] && nfq_rivals_check
        # Tethering перевешивает BPF-фильтры при смене аплинка: раздача и WAN —
        # каждый цикл (1-2 вызова tc), все интерфейсы — раз в ~30с
        if [ $((_loop_count % 15)) -eq 11 ]; then
            bpf_offload_detach
        elif [ -n "$LAST_TETHER_IFACES$LAST_WAN_IFACE" ]; then
            bpf_offload_detach $LAST_TETHER_IFACES $LAST_WAN_IFACE
        fi
        block_reconcile
        vpn_early && continue
        zapret_whitelist_check
        # до zapret_reconcile и warp_reconcile: пауза обхода и правила WARP — в этом же круге
        warp_td_check
        zapret_reconcile
        vpn_early && continue
        # каждый круг (~2 с): раз в 2 круга к порогу YT_DEAD_AFTER добавлялось
        # до ~4 с ожидания плеера на каждом мёртвом узле
        yt_dead_scan
        yt_race_sync
        vpn_early && continue
        yt_qrace_sync
        vpn_early && continue
        yt_race_t_sync
        vpn_early && continue
        meta_swap_sync
        # до сторожа и проверки сайтов: сервис закрыт по IP — им не время
        [ $((_loop_count % 5)) -eq 2 ] && ipwave_tick "$(date +%s)"
        [ $((_loop_count % 5)) -eq 4 ] && yt_oc_tick
        zapret_watchdog
        zapret_sites_check
        vpn_early && continue
        warp_reconcile
        vpn_early && continue
        warp_shape_sync # потолок отдачи — на туннель, что поднят сейчас
        warp_tg_silent  # AWG: молчащие соединения Telegram (Cloudflare принял за любой адрес)
        opera_reconcile
        vpn_early && continue
        ru_reconcile    # «российские сайты напрямую»: цепочка сетей больше не нужна — снять
        adg_apps_sync   # приложения WARP/Firefox VPN и «мимо обхода» — мимо AdGuard
        wan_exit_retry  # выход и Google для WebUI: первая проверка после смены сети не удалась — ещё раз
        # волна в WebUI — что у Google отвечает (HTTPS, QUIC, HTTP, UDP): смотрим раз в ~30 с, проверка — не чаще раза в 10 мин
        [ $((_loop_count % 15)) -eq 9 ] && yt_wave_gprobe "$(date +%s)"
        # WebUI «Переподключить» (webctl warp-reconnect ждёт, пока файл исчезнет).
        # После warp_reconcile: если VPN поднялся в этом круге, туннель уже снят и
        # переподключать нечего (до — поднимали бы его на секунды через tun)
        [ -f "$WARP_RECONN_FILE" ] && { rm -f "$WARP_RECONN_FILE"; warp_reconnect; }
        [ -f "$OPERA_RECONN_FILE" ] && { rm -f "$OPERA_RECONN_FILE"; opera_reconnect; }
        _loop_count=$(( _loop_count + 1 ))
    done
}
