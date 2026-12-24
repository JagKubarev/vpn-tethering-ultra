# shellcheck shell=sh
# ============================================================================
# «Российские сайты напрямую» при «весь трафик» (25.12): WARP_ALL_RU и OPERA_ALL_RU — у каждого выхода свой переключатель.
# Одна разметка на все выходы: цепочка VPN_RU ставит соединению бит RU_CTMARK, если адрес — в сети, выданной России
# (warp/ru-ipv4.rules, tools/rulist.py). Бит значит только «адрес российский», а не «напрямую»: решает каждый выход своим
# правилом RETURN (warp_routes_apply, opera_rules_on). Сменится выход — разметка останется.
#  - смотрим только новые соединения (NEW): 9 тысяч правил не касаются остальных пакетов. ipset в ядрах нет;
#  - цепочка пуста или не загрузилась — бита нет, и российское идёт в туннель, как без переключателя, а не наоборот;
#  - группы, сайты и приложения из «Что куда идёт» главнее: их правила стоят раньше.
# Замер 25.12, MT6580: загрузка ~1,5 с, вызов iptables -t mangle 94 мс против 32 — поэтому цепочки есть, только пока нужны
# ============================================================================
CHAIN_RU="VPN_RU"          # mangle; ещё VPN_RU_<a> и VPN_RU_<a>_<b> — части по адресу
RU_CTMARK=0x80000000       # только connmark: в метке пакета этот бит занят Android (wakeupctrl)
RU_MASK=0xa0000000         # RU_CTMARK и WARP_MARK вместе: «российское и не в WARP»
RU_RULES="$MODULE_DIR/warp/ru-ipv4.rules"
RU_LOADED=0                # 1 — сети загружены этим демоном
RU_BAD=0                   # 1 — не загрузились: в журнал один раз, до смены настроек не повторяем

# режим «TCP напрямую мёртв / белые списки» (WARP_TD): напрямую не работает и российское — всё в WARP
ru_warp()  { [ "$WARP_ALL_RU$WARP_ENABLE" = 11 ] && [ "$WARP_TD" != 1 ] && { [ "$WARP_ALL_PHONE" = 1 ] || [ "$WARP_ALL_TETHER" = 1 ]; }; }
ru_opera() { [ "$OPERA_ALL_RU$OPERA_ENABLE" = 11 ] && { [ "$OPERA_ALL_PHONE" = 1 ] || [ "$OPERA_ALL_TETHER" = 1 ]; }; }

# пустая цепочка — чтобы правила выхода могли на неё сослаться; сети загрузит ru_load после них: блок на старте не ждёт
# (создалась — значит, прежней нет, даже если мы её загружали: снёс кто-то снаружи)
ru_chain() { $iptables -t mangle -N "$CHAIN_RU" 2>/dev/null && RU_LOADED=0; return 0; }

ru_load() {
    local e
    [ "$RU_LOADED" = 0 ] && [ "$RU_BAD" = 0 ] || return 0
    # объявление цепочки в файле её очищает, и всё — одной транзакцией: перезагрузка поверх прежних — без дыры
    if e=$(${iptables%% *}-restore -w 2 --noflush < "$RU_RULES" 2>&1) || e=$(${iptables%% *}-restore --noflush < "$RU_RULES" 2>&1); then
        RU_LOADED=1
        log "Российские сайты напрямую: сети загружены ($(sed -n '1s/.*(\(.*\)), сетей: \([0-9]*\).*/\2, \1/p' "$RU_RULES"))"
    else
        RU_BAD=1
        log "WARNING: российские сети не загрузились ($(echo "$e" | tail -n 1 | cut -c1-120)) — российские сайты идут в туннель"
    fi
}

ru_off() {   # [force] — и цепочки убитого демона
    local l
    [ "$RU_LOADED" = 1 ] || [ "$1" = force ] || return 0
    l=$($iptables -t mangle -S 2>/dev/null | sed -n "s/^-N \(${CHAIN_RU}\(_[0-9_]*\)\{0,1\}\)$/\1/p")
    [ -n "$l" ] || { RU_LOADED=0; return 0; }
    # объявление — очистить (ссылки частей друг на друга), потом удалить; одной транзакцией
    { echo "*mangle"; echo "$l" | sed 's/.*/:& - [0:0]/'; echo "$l" | sed 's/^/-X /'; echo COMMIT; } > "$RU_RULES.off" 2>/dev/null
    # на цепочку ещё ссылаются правила выхода — не снимется ничего, повтор в следующем круге
    { ${iptables%% *}-restore -w 2 --noflush < "$RU_RULES.off" 2>/dev/null || \
        ${iptables%% *}-restore --noflush < "$RU_RULES.off" 2>/dev/null; } && RU_LOADED=0
    rm -f "$RU_RULES.off"
}

# из цикла, после warp_reconcile и opera_reconcile: правил, которым нужна цепочка, не осталось — снять
ru_reconcile() {
    [ "$RU_LOADED" = 1 ] || return 0
    { ru_warp && [ "$WARP_RT_ON" = 1 ]; } || { ru_opera && [ -n "$OPERA_RULES_SIG" ]; } || ru_off
}

# адреса, к которым сейчас идут прямые российские соединения (мимо WARP), — « a b c »: их сокеты не закрываем
ru_direct_dsts() {
    [ -n "$CONNTRACK_BIN" ] || return 0
    $CONNTRACK_BIN -L --mark "$RU_CTMARK/$RU_MASK" 2>/dev/null | sed -n 's/^[^=]*src=[^ ]* dst=\([^ ]*\) .*/\1/p' | sort -u | tr '\n' ' '
}

# российское снова в туннель: открытое напрямую шло бы так до своего конца. Печатает, сколько сброшено
ru_drop_direct() {
    local c=""
    [ -n "$CONNTRACK_BIN" ] && c=$($CONNTRACK_BIN -D --mark "$RU_CTMARK/$RU_CTMARK" 2>&1 | sed -n 's/.* \([0-9][0-9]*\) flow entries.*/\1/p')
    echo "${c:-0}"
}
