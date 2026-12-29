# shellcheck shell=sh
# lib/common.sh — общее: журнал (log), режим из кэша, sysctl, статус и описание
# модуля, ip rule из файла правил.
# Часть демона service.sh: подключается из него через ".", сам не запускается.
# Настройки (USER CONFIG) и общие переменные — в service.sh.

WARP_RESTART_FLAG=/data/local/tmp/vpn_tether_restart   # webctl restart: блок WARP и DNS телефона на выходе не снимать
restart_flag_fresh() { [ -n "$(find "$WARP_RESTART_FLAG" -mmin -1 2>/dev/null)" ]; }   # флаг моложе минуты
LOG_DAY=""   # дата последней строки журнала (log): при смене — строка «=== ДД.ММ.ГГГГ ===»

log() {
    local msg="$*"
    
    if [ "$msg" = "$LAST_LOG_MSG" ]; then
        LAST_LOG_COUNT=$((LAST_LOG_COUNT + 1))
        if [ $LAST_LOG_COUNT -eq $LOG_REPEAT_THRESHOLD ]; then
            echo "[$(date '+%H:%M:%S')] (previous message repeated $LOG_REPEAT_THRESHOLD times)" >> "$LOG_FILE"
        fi
        if [ $LAST_LOG_COUNT -gt $LOG_REPEAT_THRESHOLD ]; then
            echo "vpn_tether: $*" > /dev/kmsg 2>/dev/null || true
            return
        fi
    else
        if [ $LAST_LOG_COUNT -gt $LOG_REPEAT_THRESHOLD ]; then
            echo "[$(date '+%H:%M:%S')] (previous message repeated total $LAST_LOG_COUNT times)" >> "$LOG_FILE"
        fi
        LAST_LOG_MSG="$msg"
        LAST_LOG_COUNT=1
    fi
    
    if [ -f "$LOG_FILE" ]; then
        local _sz
        _sz=$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)
        if [ "$_sz" -gt 512000 ]; then
            [ -f "${LOG_FILE}.old" ] && rm -f "${LOG_FILE}.old" 2>/dev/null
            mv "$LOG_FILE" "${LOG_FILE}.old" 2>/dev/null
            LOG_DAY=""
        fi
    fi
    # строка с датой — в начале журнала и при смене суток: время в строках без даты, а журнал тянется
    # через сутки (11.12: вчерашние строки за тот же час приняли за сегодняшние)
    local _now _day
    _now=$(date '+%d.%m.%Y %H:%M:%S'); _day=${_now%% *}
    # фоновые проверки ( … ) & несут свою копию LOG_DAY: после полуночи или перевода журнала в .old строку дня мог уже
    # написать другой процесс (дубль) или никто (новый файл без даты) — при смене дня или пустом файле сверяемся с
    # самим файлом (ревью 14.12; grep — раз в сутки на процесс)
    if [ "$_day" != "$LOG_DAY" ] || [ ! -s "$LOG_FILE" ]; then
        grep -qx "=== $_day ===" "$LOG_FILE" 2>/dev/null || echo "=== $_day ===" >> "$LOG_FILE"
        LOG_DAY="$_day"
    fi
    local full_msg="[${_now#* }] $msg"
    echo "$full_msg" >> "$LOG_FILE"
    echo "vpn_tether: $msg" > /dev/kmsg 2>/dev/null || true
    $ANDROID_LOG -t vpn_tether "$msg" 2>/dev/null || true
}

# Из фоновых подоболочек (закрытие сокетов «весь трафик»): только дописать строку — без ротации и счётчика повторов,
# они в основном процессе; иначе фон и цикл могли одновременно переносить журнал в .old (ревью 28.11)
log_bg() {
    echo "[$(date '+%H:%M:%S')] $*" >> "$LOG_FILE"
    $ANDROID_LOG -t vpn_tether "$*" 2>/dev/null || true
}

# Режим берётся из кэша, а не из файла: action.sh меняет файл ДО сигнала, и
# итерация, попавшая между ними, перестраивала всё без ack (а потом ещё раз).
# Кэш обновляется только при обработке USR1 и на старте.
VPN_TARGET=""
refresh_vpn_target() { if [ -f "$FLAG_FILE" ]; then VPN_TARGET=1; else VPN_TARGET=0; fi; }
is_vpn_tether_enabled() { [ "$VPN_TARGET" = "1" ]; }

is_excluded_iface() {
    case "$1" in
        tun*|wg*|awg*|vpn*|warp*|ppp*|lo|rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|stnet*|epdg*|dummy*|sit*|ip6*|ifb*|v4-*|clat*|ipsec*|bond*|bridge*|pan*|bt-*|veth*|docker*|lxc*|virbr*|macvlan*|ipvlan*|vlan*|p2p*|vgate*)
            # p2p* — Wi-Fi Direct / Quick Share (свой DHCP), не раздача
            # vgate* — служебный OnePlus/Android 17 (03.11, 4PDA): не раздача и не VPN
            return 0 ;;
    esac
    return 1
}

set_sysctl() {
    local key="$1" val="$2"
    [ -z "$key" ] && return 0
    sysctl -w "$key=$val" >/dev/null 2>&1 || \
    echo "$val" > "/proc/sys/$(echo "$key" | tr . /)" 2>/dev/null || return 1
}

update_status() {
    local mode=$1 ifaces=$2 profile=$3
    local tun0_mtu=$($ip link show "$TUN_NAME" 2>/dev/null | awk '/mtu/{for(i=1;i<=NF;i++) if($i=="mtu"){print $(i+1);exit}}')
    local status_line=""
    
    if [ "$mode" = "vpn" ]; then
        status_line="✅ VPN ON"
    elif [ "$mode" = "blocked" ]; then
        status_line="⛔ VPN выбран, но не поднят — раздача заблокирована (kill-switch)"
    else
        status_line="🔴 VPN OFF"
    fi
    [ -n "$profile" ] && status_line="$status_line [$profile]"
    [ -n "$tun0_mtu" ] && status_line="$status_line | tun0 MTU: $tun0_mtu"
    [ $CURRENT_MSS -gt 0 ] && status_line="$status_line | MSS: $CURRENT_MSS ($MSS_METHOD)"
    [ "$mode" != "blocked" ] && [ -n "$DNS_STATE" ] && status_line="$status_line | DNS: $DNS_STATE"
    if [ "$DNS_DEGRADED" = "1" ]; then
        status_line="$status_line | ⚠️ DoH недоступен — DNS обычный"
    elif [ "$PHONE_DNS_ON" = "1" ]; then
        status_line="$status_line | DNS телефона: dnsproxy"
    fi
    LAST_STATUS_MODE="$mode"
    LAST_STATUS_IFACES="$ifaces"

    # Строки 1-2 — как раньше (совместимость), дальше КЛЮЧ=значение для
    # action.sh: он собирает из них понятный человеку текст.
    local vpn_up=0 up_host
    vpn_up_now && vpn_up=1
    [ -n "$ZAPRET_ARGS_RUN" ] && zapret2_gfake_upd
    up_host=$(echo "${DNS_ALT_UPS:-$DNS_UPSTREAMS}" | awk '{print $1}' | sed -E 's#^[a-z0-9]+://##; s#[/:].*##')
    {
        printf '%s\n%s\n' "$status_line" "$ifaces"
        echo "mode=$mode"
        echo "target=$(is_vpn_tether_enabled && echo vpn || echo direct)"
        echo "ifaces=$(echo "$ifaces" | tr '/' ' ' | sed 's/no-tether//')"
        echo "vpn_up=$vpn_up"
        echo "dns_state=$DNS_STATE"
        echo "dns_degraded=$DNS_DEGRADED"
        echo "dns_wifi=$DNS_WIFI_BAD"
        echo "dns_alt=$([ -n "$DNS_ALT_UPS" ] && echo 1 || echo 0)"
        echo "ggc=$([ -n "$GGC_STATE" ] && echo on || echo off)"
        echo "yt_dead=$([ "$YT_DEAD_STATE" = on ] && echo on || echo off)"
        # сколько застрявших видеосоединений порвано (yt_retry_hits) и запросов без ответа
        [ "$YT_DEAD_STATE" = on ] && echo "yt_retry_kills=$YT_RETRY_KILLS" && echo "yt_retry_rsts=$YT_RETRY_RSTS" && echo "yt_req_kills=$YT_REQ_KILLS" && echo "yt_idle_kills=$YT_IDLE_KILLS" && echo "yt_pokes=$YT_POKES"
        yt_ramp_on && echo "yt_ramp=$YT_RAMP_N"
        [ "$YT_RACE" = 1 ] && echo "yt_race=$YT_RACE_STATE"
        [ "$YT_QRACE" = 1 ] && echo "yt_qrace=$YT_QRACE_STATE"
        [ "$YT_RACE_TETHER" = 1 ] && echo "yt_race_t=$YT_RACE_T_STATE"
        [ "$META_SWAP" = 1 ] && echo "meta_swap=${META_SWAP_STATE}${META_SWAP_LAST:+ $META_SWAP_LAST}"
        [ "$YT_DEAD_STATE" = on ] && echo "yt_front=$YT_FRONT_N"
        echo "zwd=$ZAPRET_WATCHDOG"
        echo "pause=$VT_PAUSE"
        echo "stealth=$([ "$STEALTH_STATE" = on ] && echo on || echo off)"
        echo "stealth_strict=$TETHER_TTL_STRICT"
        echo "stealth_ttlfix=$TTLFIX_ON"
        echo "ttl_foreign=$(stealth_foreign)"
        echo "stealth_rivals=$STEALTH_RIVALS"
        echo "nfq_rivals=$NFQ_RIVALS"
        [ -s "$YT_GPROBE_FILE" ] && echo "gprobe=$(cat "$YT_GPROBE_FILE")"
        [ "${YT_QWAVE_UNTIL:-0}" -gt "$(date +%s)" ] && echo "qwave=1" && echo "qwave_adg=$YT_QWAVE_ADG"
        echo "ipwave=$IPW_ON"
        echo "yt_cache=$YT_OC_V"
        echo "stealth_rival_rules=$STEALTH_RIVAL_RULES"
        echo "phone_dns=$PHONE_DNS_ON"
        echo "dns_phone_enabled=$DNS_PHONE"
        echo "dnsproxy_enable=$DNSPROXY_ENABLE"
        echo "dns_upstream=$up_host"
        # гео-DoH: хост, «off» — все молчат (гео-имена через основной), пусто — гео-строки нет (VPN с dnat/cache/doh,
        # основной — тот же гео-DoH): файл стоит, только пока он в аргументах dnsproxy (ревью 17.11)
        echo "dns_geo=$(case "$DNSPROXY_SIG" in "direct-doh|"*|"vpn-geo|"*)
            if [ "$DNS_GEO_OFF" = 1 ]; then echo off; elif [ -s "$DNS_GEO_FILE" ]; then dns_hosts_of $DNS_GEO_ACT; fi ;; esac)"
        # раскладка: серверов|сервисов с прокси|всего; список серверов — кнопке «Обновить» (webctl geolist-update)
        case "$DNSPROXY_SIG" in "direct-doh|"*|"vpn-geo|"*) if [ -s "$DNS_GEO_FILE" ] && [ "$DNS_GEO_OFF" != 1 ]; then
            echo "dns_geo_ups=$(echo $DNS_GEO_UPSTREAMS)"
            dns_geo_map_valid && echo "dns_geo_map=$(grep -v '^[#-]' "$DNS_GEO_MAP_FILE" | cut -d'|' -f1 | sort -u | grep -c .)$(sed -n '1s/^[^|]*//p' "$DNS_GEO_MAP_FILE")"
        fi ;; esac
        echo "kill_switch=$KILL_SWITCH"
        echo "mtu=$tun0_mtu"
        echo "mss=$CURRENT_MSS"
        echo "quic_uids=$QUIC_UIDS"
        echo "quic_fake=$QUIC_FAKE_UIDS"
        echo "quic_net=$QUIC_NET"
        echo "zapret=$ZAPRET_STATE"
        echo "zapret_caps=$ZAPRET_CAPS"
        echo "curl_src=$CURL_SRC"
        echo "zapret_auto=$(cat "$ZAPRET_LIST_AUTO" 2>/dev/null | grep -c '[a-z0-9]')"
        echo "zapret_per_net=$ZAPRET_PER_NET"
        # стратегия nfqws2, которой он запущен (имя файла; нет файла — vt_soft_crck), и свои приёмы
        [ -n "$ZAPRET_ARGS_RUN" ] && echo "zapret2_strategy=$(basename "$(zapret2_strat_file)" .conf)$([ -n "$ZAPRET2_ARGS" ] && echo +)"
        [ -n "$ZAPRET_ARGS_RUN" ] && echo "zapret2_src=$ZAPRET2_NET_SRC"
        [ -n "$ZAPRET_ARGS_RUN" ] && echo "zapret2_gfake=$Z2_GF"
        [ -n "$ZAPRET_ARGS_RUN" ] && echo "zapret2_ts=$Z2_TS"
        echo "zapret_alt_n=$ZAPRET_ALT_N"
        echo "net_key=$NET_KEY"
        echo "net_label=$NET_LABEL"
        echo "meta_eu=$DNS_META_EU"
        echo "meta_eu_on=$DNSPROXY_META_ON"
        echo "meta_ecs=$DNS_META_ECS"
        echo "wan=$LAST_WAN_IFACE"
        echo "opera=$([ "$OPERA_ENABLE" = 1 ] && echo "$OPERA_STATE" || echo disabled)"
        echo "opera_endpoint=$OPERA_ENDPOINT"
        echo "opera_proto=$OPERA_PROTO"
        echo "opera_country=${OPERA_CUR_COUNTRY:-$OPERA_FX_COUNTRY}"
        echo "opera_colo=$OPERA_COLO"
        echo "opera_loc=$OPERA_LOC"
        echo "opera_err=$OPERA_ERR"
        echo "opera_ips=$OPERA_NETS"
        echo "opera_skip=${OPERA_DOM_SKIP:-0}"
        # «к своему серверу через Firefox VPN»: пока подключается сам Firefox VPN, туннеля ещё нет, но это не «выключен»
        echo "warp=$(if [ "$WARP_ENABLE" != 1 ]; then echo disabled
            elif [ "$WARP_STATE" = off ] && [ "$WARP_FX_TS" != 0 ]; then echo starting; else echo "$WARP_STATE"; fi)"
        echo "warp_conf=$WARP_CUR"
        echo "warp_note=$WARP_NOTE"
        echo "warp_colo=$WARP_COLO_UP"
        echo "warp_geo=$WARP_LOC_UP"
        echo "warp_cf=$WARP_CF"
        echo "warp_fx=$(warp_fx_on && echo 1 || echo 0)"
        echo "warp_loc=$WARP_CT_LOC"
        echo "warp_ct_fx=$([ "$WARP_CT_STEP" = 4 ] && echo 1 || echo 0)"
        echo "warp_ct_note=$(warp_ct_want && [ "$WARP_CT_STEP" = 0 ] && echo "$WARP_CT_NOTE")"
        echo "warp_mq=$([ -n "$USQUE_BIN" ] && echo 1 || echo 0)"
        echo "warp_mq_via=$([ "$WARP_CUR" = masque ] && echo "$WARP_MQ_VIA")"
        echo "warp_chain=$([ -n "$WARP_CHAIN" ] && echo "$WARP_CH_STATE" || echo off)"
        echo "warp_chain_ip=$WARP_CH_IP"
        echo "warp_chain_loc=$WARP_CH_LOC"
        echo "warp_chain_note=$WARP_CH_NOTE"
        echo "warp_block=$WARP_BLK_LVL"
        echo "warp_td=$WARP_TD"
        echo "warp_td_why=$WARP_TD_WHY"
        echo "warp_wl_seen=$WARP_WL_SEEN"
        echo "conf_note=$USER_CONF_NOTE"
        echo "updated=$(date '+%H:%M:%S')"
    } > "$STATUS_FILE.tmp" 2>/dev/null && mv -f "$STATUS_FILE.tmp" "$STATUS_FILE"

    update_description "$mode" "$ifaces"
}

# wlan2/rndis0 -> "Wi-Fi, USB"
friendly_ifaces() {
    local out="" i n
    for i in $(echo "$*" | tr '/' ' '); do
        case "$i" in
            wlan*|ap*|swlan*|softap*|hotspot*) n="Wi-Fi" ;;
            rndis*|ncm*|usb*)                 n="USB" ;;
            bt-pan|bnep*)                     n="Bluetooth" ;;
            eth*)                             n="Ethernet" ;;
            no-tether|"")                     continue ;;
            *)                                n="$i" ;;
        esac
        case ", $out, " in *", $n, "*) ;; *) out="${out:+$out, }$n" ;; esac
    done
    echo "$out"
}

# Текущее состояние — в описание модуля (список модулей KernelSU/Magisk).
# Пишем только при изменении; на выходе демона возвращаем обычное описание.
MODULE_DESC_DEFAULT="Раздача Wi-Fi/USB через VPN или напрямую: защита от утечек, зашифрованный DNS (DoH), обход блокировок. Action — переключить VPN/напрямую."
update_description() {
    [ "$STATUS_IN_DESCRIPTION" = "1" ] || return 0
    local mode="$1" ifaces="$2" f="$MODULE_DIR/module.prop" names d up_host
    [ -f "$f" ] || return 0
    names=$(friendly_ifaces "$ifaces")
    up_host=$(echo "$DNS_UPSTREAMS" | awk '{print $1}' | sed -E 's#^[a-z0-9]+://##; s#[/:].*##')
    case "$mode" in
        vpn)     d="Раздача через VPN${names:+ · $names}" ;;
        blocked) d="VPN не подключён — раздача приостановлена" ;;
        *)
            if [ -z "$names" ]; then
                d="Раздача выключена · режим: $(is_vpn_tether_enabled && echo VPN || echo напрямую)"
            else
                d="Раздача напрямую · $names"
            fi ;;
    esac
    if [ "$DNS_DEGRADED" = "1" ]; then
        d="$d · DoH не отвечает, DNS обычный"
    elif [ "$mode" = "direct" ] && [ -n "$names" ]; then
        case "$DNS_STATE" in dnsproxy*) d="$d · DNS: $up_host" ;; esac
    fi
    [ "$mode" = "direct" ] && [ -n "$names" ] && [ "$ZAPRET_STATE" = "on" ] && d="$d · обход DPI"
    # пауза модуля (VT_PAUSE): видно и в списке модулей, чтобы не забыть снять
    [ "$VT_PAUSE" = 1 ] && d="$d · ПАУЗА: обход, DNS, WARP выкл."
    d="$d · Action — переключить"
    set_description "$d"
}
set_description() {
    local f="$MODULE_DIR/module.prop"
    [ -f "$f" ] || return 0
    [ "$(sed -n 's/^description=//p' "$f")" = "$1" ] && return 0
    awk -v d="$1" '/^description=/ {print "description=" d; next} {print}' "$f" > "$f.tmp" 2>/dev/null && \
        grep -q '^id=' "$f.tmp" && cat "$f.tmp" > "$f"
    rm -f "$f.tmp"
}

# Пакет приложения: "pkg" — основной пользователь, "pkg@N" — клон в
# пользователе N (MultiApp, второе пространство): uid = N*100000 + appId,
# данные в /data/user/N/pkg. uid — по владельцу папки данных.
pkg_uid() {
    case "$1" in
        *@*) stat -c %u "/data/user/${1##*@}/${1%@*}" 2>/dev/null ;;
        *) stat -c %u "/data/data/$1" 2>/dev/null ;;
    esac
}
# Из списка пакетов — установленные: pkg и его клоны pkg@N
pkg_with_clones() {
    local p d n
    for p in $*; do
        [ -d "/data/data/$p" ] && echo "$p"
        for d in /data/user/*/"$p"; do
            [ -d "$d" ] || continue
            n=${d#/data/user/}; n=${n%%/*}
            [ "$n" = "0" ] || echo "$p@$n"
        done
    done
}

save_rule() { printf '%s\n' "$*" >> "$RULES_FILE"; }
clear_rules_file() { rm -f "$RULES_FILE"; touch "$RULES_FILE"; }

ip_rule_add() {
    if $ip rule add "$@" 2>/dev/null; then
        save_rule "$*"
        log "Added ip rule: $*"
        return 0
    fi
    return 1
}

ip_rule_del_all() {
    [ -f "$RULES_FILE" ] || return 0
    while IFS= read -r rule || [ -n "$rule" ]; do
        rule="${rule## }"
        rule="${rule%% }"
        [ -z "$rule" ] && continue
        $ip rule del $rule 2>/dev/null || log "Failed to delete rule: $rule"
    done < "$RULES_FILE"
    rm -f "$RULES_FILE"
}

phone_status_refresh() {
    [ -n "$LAST_STATUS_MODE" ] && update_status "$LAST_STATUS_MODE" "$LAST_STATUS_IFACES" "$CURRENT_NET_PROFILE"
}

