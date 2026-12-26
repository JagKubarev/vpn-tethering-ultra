# shellcheck shell=ash
# lib/meta.sh — подмена портов в «волну» Meta (META_SWAP): запуск и остановка bin/vtswap. Подключается из service.sh.
#
# YOTA минут на пять раз в ~15 перестаёт пропускать новые соединения к Instagram, Facebook и WhatsApp: рукопожатие TCP проходит, дальше
# тишина. Уже открытые живут, и порт, с которого к этому же адресу недавно было соединение, тоже проходит (26.12, шесть волн, стенд
# measurements/2026-12-25-instagram-wave: последняя — 446 из 450 проб против 33 из 450). vtswap держит запас таких портов и в волну
# отдаёт их приложениям телефона (SNAT, цепочки VPN_MSWAP*). Сам узнаёт начало и конец — вне волны подмена мешает (149 из 180 против 180)

meta_swap_rules_off() {   # правила vtswap: сам снимает по TERM, это — если его убили
    local l
    $iptables -t nat -S POSTROUTING 2>/dev/null | sed -n "s/^-A \(POSTROUTING .*-j VPN_MSWAP\)\$/\1/p" | while read -r l; do
        # shellcheck disable=SC2086
        $iptables -t nat -D $l 2>/dev/null
    done
    $iptables -t nat -S OUTPUT 2>/dev/null | sed -n "s/^-A \(OUTPUT .*-j VPN_MSWAPD\)\$/\1/p" | while read -r l; do
        # shellcheck disable=SC2086
        $iptables -t nat -D $l 2>/dev/null
    done
    $iptables -S OUTPUT 2>/dev/null | sed -n "s/^-A \(OUTPUT .*-j VPN_MSWAPQ\)\$/\1/p" | while read -r l; do
        # shellcheck disable=SC2086
        $iptables -D $l 2>/dev/null
    done
    $iptables -t nat -F VPN_MSWAP 2>/dev/null; $iptables -t nat -X VPN_MSWAP 2>/dev/null
    $iptables -t nat -F VPN_MSWAPD 2>/dev/null; $iptables -t nat -X VPN_MSWAPD 2>/dev/null
    $iptables -F VPN_MSWAPQ 2>/dev/null; $iptables -X VPN_MSWAPQ 2>/dev/null
}
meta_swap_exempt_off() {
    local _n=0
    while [ $_n -lt 8 ] && $iptables -t nat -D OUTPUT -m owner --gid-owner "$META_SWAP_GID" -j RETURN 2>/dev/null; do _n=$((_n + 1)); done
}
# соединения vtswap — мимо AdGuard (он принял бы их сам, и «запас» не дошёл бы до сети); место — как у гонок, перед ним
meta_swap_exempt_on() {
    local n
    meta_swap_exempt_off
    n=$($iptables -t nat -S OUTPUT 2>/dev/null | grep '^-A ' | grep -n ' -j ADGUARD_OUTPUT$' | head -n 1 | cut -d: -f1)
    if [ -n "$n" ]; then $iptables -t nat -I OUTPUT "$n" -m owner --gid-owner "$META_SWAP_GID" -j RETURN 2>/dev/null
    else $iptables -t nat -A OUTPUT -m owner --gid-owner "$META_SWAP_GID" -j RETURN 2>/dev/null; fi
}
meta_swap_exempt_ok() {
    $iptables -t nat -S OUTPUT 2>/dev/null | awk -v g="--gid-owner $META_SWAP_GID -j RETURN" '
        / -j ADGUARD_OUTPUT$/ { if (!e) bad = 1 }
        index($0, g) { e = 1 }
        END { exit !(e && !bad) }'
}
meta_swap_off() {
    [ "$META_SWAP_STATE" = off ] && return 0    # пусто — запуск демона: хвост прошлого
    # shellcheck disable=SC2046
    _opera_kill $(_opera_pids "$VTSWAP_BIN" "")
    meta_swap_rules_off
    meta_swap_exempt_off
    rm -f "$META_SWAP_FILE" "$META_SWAP_FILE.tmp"
    [ -n "$META_SWAP_STATE" ] && log "Meta: подмена портов в волну выключена"
    META_SWAP_STATE=off; META_SWAP_SIG=""; META_SWAP_LAST=""
}
meta_swap_want() {
    [ "$META_SWAP" = 1 ] && [ -n "$VTSWAP_BIN" ] && [ -n "$SUG_CMD" ] && [ -n "$CONNTRACK_BIN" ] && [ "$ZAPRET_PHONE" = 1 ] && \
        [ "$ZAPRET_STATE" = on ] && zapret_cap own && [ -r /proc/net/nf_conntrack ] || return 1
    # волны видели только у мобильного оператора; телефон идёт не напрямую — подменять нечего
    case "$LAST_WAN_IFACE" in ''|*wlan*|eth*|ap*|bt-*) return 1 ;; esac
    vpn_up_now && return 1
    [ "$WARP_ALL_PHONE$WARP_STATE" = 1up ] && return 1
    [ "$OPERA_ALL_PHONE$OPERA_STATE" = 1on ] && return 1
    return 0
}
# из цикла (~2 с), после zapret_reconcile
meta_swap_sync() {
    local now ifc sig st="" a b c
    if ! meta_swap_want; then
        [ "$META_SWAP_STATE" = off ] || { meta_swap_off; phone_status_refresh; }
        return 0
    fi
    now=$(date +%s)
    META_SWAP_TICK=$((META_SWAP_TICK + 1))
    if [ "$META_SWAP_STATE" = on ]; then
        read -r st a b c 2>/dev/null < "$META_SWAP_FILE"
        if [ -n "$st" ] && [ "$st" != "$META_SWAP_LAST" ]; then
            if [ "$st" = wave ]; then
                META_SWAP_WAVE=$a
                log "Meta: оператор не пускает новые соединения (волна) — приложениям телефона порты недавних соединений, адресов $b"
            elif [ "$META_SWAP_LAST" = wave ]; then
                log "Meta: новые соединения снова проходят, волна была $((now - META_SWAP_WAVE)) с — подмену портов снял"
            fi
            META_SWAP_LAST=$st
            phone_status_refresh
        fi
    fi
    sig="$LAST_WAN_IFACE|$LAST_WAN_IP"
    if [ "$META_SWAP_STATE" = on ] && [ "$sig" = "$META_SWAP_SIG" ]; then
        [ $((META_SWAP_TICK % 15)) -eq 0 ] || return 0
        if [ -n "$(_opera_pids "$VTSWAP_BIN" "")" ]; then
            meta_swap_exempt_ok || meta_swap_exempt_on
            return 0
        fi
        log "WARNING: Meta: vtswap (подмена портов) остановился — запускаю снова"
    fi
    [ $((now - META_SWAP_TS)) -lt 20 ] && return 0
    META_SWAP_TS=$now
    ifc="$LAST_WAN_IFACE"     # IPv4 в сети с CLAT — у v4-<WAN>
    $ip -4 addr show "$ifc" 2>/dev/null | grep -q "inet " || ifc="v4-$LAST_WAN_IFACE"
    $ip -4 addr show "$ifc" 2>/dev/null | grep -q "inet " || return 0     # сеть ещё поднимается
    # shellcheck disable=SC2046
    _opera_kill $(_opera_pids "$VTSWAP_BIN" "")
    meta_swap_rules_off
    meta_swap_exempt_on
    [ "$(wc -c 2>/dev/null < "$META_SWAP_LOG" || echo 0)" -gt 65536 ] && : > "$META_SWAP_LOG"
    rm -f "$META_SWAP_FILE"
    # shellcheck disable=SC2086
    setsid $SUG_CMD "$META_SWAP_GID" -c "exec $VTSWAP_BIN $ifc $CONNTRACK_BIN $META_SWAP_FILE $META_SWAP_FILE.sim" </dev/null >>"$META_SWAP_LOG" 2>&1 &
    [ "$META_SWAP_STATE" = on ] || log "Meta: подмена портов в волну включена (телефон, $ifc)"
    META_SWAP_STATE=on; META_SWAP_SIG="$sig"; META_SWAP_LAST=""
    phone_status_refresh
}
