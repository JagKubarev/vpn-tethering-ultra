log(){ echo "   log: $*" | cut -c1-90; }; vpn_up_now(){ return 1; }
NOW=1000000; date(){ echo $NOW; }     # часы стенда
F=1; Y=1; echo 0 > /data/local/tmp/vtwlc
zapret_http_ok(){ echo x >> /data/local/tmp/vtwlc; [ $F = 1 ]; }; zapret_tls_ok(){ [ $Y = 1 ]; }
ZAPRET_ENABLE=1; NFQWS_BIN=x; LAST_WAN_IFACE=r; ZAPRET_WL=0; ZAPRET_WL_WAN=r; ZAPRET_WL_LAST=0; WARP_TD=0; DNS_DEGRADED=0; DNS_ALT_UPS=""; DNS_UPS_ERR_TS=0
WARP_ENABLE=1; OPERA_ENABLE=1; WARP_STATE=up; OPERA_STATE=on
dns_hosts_of() { echo $* | sed -E 's#[a-z0-9]+://([^/: ]+)[^ ]*#\1#g'; }
ZAPRET_WL_FOREIGN="216.239.38.120 140.82.121.4 104.16.124.96 17.253.144.10"
ZAPRET_WL_HITS=0       # подряд проверок «похоже на белые списки» (вход — со второй)
ZAPRET_WL_OUT_TS=0     # с какого времени не поднят ни один выход (0 — поднят или все выключены)
ZAPRET_WL_PER=60
zapret_wl_outs_down() {   # now
    local n=0
    if [ "$WARP_ENABLE" = 1 ]; then n=1; [ "$WARP_STATE" = up ] && n=2; fi
    if [ "$OPERA_ENABLE" = 1 ] && [ "$n" != 2 ]; then n=1; [ "$OPERA_STATE" = on ] && n=2; fi
    [ "$n" = 1 ] || { ZAPRET_WL_OUT_TS=0; return 1; }
    [ "$ZAPRET_WL_OUT_TS" != 0 ] || ZAPRET_WL_OUT_TS=$1
    [ $(($1 - ZAPRET_WL_OUT_TS)) -ge 90 ]
}
zapret_wl_suspect() {
    local now o=1
    now=$(date +%s)
    ZAPRET_WL_PER=60
    zapret_wl_outs_down "$now" && o=0
    [ "$DNS_DEGRADED" = "1" ] && return 0
    case "$DNS_ALT_UPS" in https://[0-9]*) case "$(dns_hosts_of "$DNS_ALT_UPS")" in *[!0-9.]*) ;; *) return 0 ;; esac ;; esac
    [ $((now - DNS_UPS_ERR_TS)) -lt 180 ] && return 0
    [ "$o" = 0 ] || return 1
    [ "$ZAPRET_WL" = 1 ] || [ "$ZAPRET_WL_HITS" -gt 0 ] || ZAPRET_WL_PER=300
    return 0
}
zapret_whitelist_check() {
    local now f a p ps alive s=1
    zapret_wl_suspect && s=0
    # дешёвое — первым: поводов и паузы нет — делать нечего
    [ "$ZAPRET_WL" = "1" ] || [ "$s" = 0 ] || { ZAPRET_WL_HITS=0; return 0; }
    [ "$ZAPRET_ENABLE" = "1" ] && [ -n "$NFQWS_BIN" ] && [ -n "$LAST_WAN_IFACE" ] || { ZAPRET_WL=0; ZAPRET_WL_HITS=0; return 0; }
    # VPN: прямой путь не проверить, и обход раздаче не нужен
    vpn_up_now && { ZAPRET_WL=0; ZAPRET_WL_HITS=0; return 0; }
    # DoH ожил — белых списков нет (в них молчат все DoH), даже если проверочные
    # адреса оператор закрыл отдельно (как 8.8.8.8 3 июля) — иначе пауза навсегда.
    # Кроме «всё через WARP» (warp_td_check): DoH ходит через туннель и отвечает при любых списках
    if [ "$ZAPRET_WL" = "1" ] && [ "$WARP_TD" != "1" ] && [ "$s" != 0 ]; then
        log "zapret: DoH снова отвечает — белых списков нет, обход включаю"
        ZAPRET_WL=0; ZAPRET_WL_HITS=0; return 0
    fi
    # сменилась сеть — проверить сразу, а не через минуту
    [ "$LAST_WAN_IFACE" != "$ZAPRET_WL_WAN" ] && { ZAPRET_WL_WAN="$LAST_WAN_IFACE"; ZAPRET_WL_LAST=0; }
    now=$(date +%s)
    [ $((now - ZAPRET_WL_LAST)) -ge "$ZAPRET_WL_PER" ] || return 0
    ZAPRET_WL_LAST=$now
    # зарубежные — параллельно: цикл демона стоит, пока идёт проверка
    f="/data/local/tmp/vtwltest.$$"
    rm -f "$f".*
    ps=""
    for a in $ZAPRET_WL_FOREIGN; do
        ( zapret_http_ok "$a" && : > "$f.$a" ) </dev/null >/dev/null 2>&1 &
        ps="$ps $!"
    done
    # до конца, а не до сигнала: USR1 (Action, «Применить») прерывает wait, и
    # недоделанная проверка считалась провалом — ложная пауза обхода (ревью PR #19)
    for p in $ps; do while kill -0 "$p" 2>/dev/null; do wait "$p" 2>/dev/null; done; done
    alive=0
    for a in $ZAPRET_WL_FOREIGN; do [ -f "$f.$a" ] && alive=1; done
    if [ "$alive" = 1 ]; then
        [ "$ZAPRET_WL" = "1" ] && log "zapret: зарубежные адреса снова открываются — белых списков нет, обход включаю"
        ZAPRET_WL=0; ZAPRET_WL_HITS=0
    elif zapret_tls_ok 77.88.55.242; then
        ZAPRET_WL_HITS=$((ZAPRET_WL_HITS + 1))
        # вход — со второй проверки подряд (минута): одна неудача — не повод
        if [ "$ZAPRET_WL" != "1" ] && [ "$ZAPRET_WL_HITS" -ge 2 ]; then
            log "zapret: похоже, белые списки оператора (Яндекс открывается, четыре зарубежных адреса — нет, 2 проверки подряд) — обход на паузе, проверяю раз в минуту"
            ZAPRET_WL=1
        fi
    fi
    # не отвечает и Яндекс — нет связи вообще: состояние не меняем
    rm -f "$f".*
}
# t описание секунд пауза проверок_не_меньше проверок_не_больше : цикл демона каждые 10 с
t(){ : > /data/local/tmp/vtwlc; e=$((NOW+$2)); while [ $NOW -lt $e ]; do NOW=$((NOW+10)); zapret_whitelist_check; done
 c=$(( $(grep -c x /data/local/tmp/vtwlc) / 4 )); { [ "$ZAPRET_WL" = $3 ] && [ $c -ge $4 ] && [ $c -le $5 ]; } && r=ок || r=ПЛОХО; echo "$r $1: пауза=$ZAPRET_WL проверок=$c"; }
F=0; t "всё поднято" 900 0 0 0
OPERA_STATE=fail; t "Opera мертва, WARP жив" 900 0 0 0
WARP_STATE=starting; t "WARP пропал на 80 с" 80 0 0 0
WARP_STATE=up; t "WARP вернулся" 300 0 0 0
F=1; WARP_STATE=fail; t "оба мертвы 15 мин, сеть обычная — раз в 5 мин" 900 0 2 4
F=0; t "включился список" 420 1 2 7
WARP_STATE=off; OPERA_STATE=off; t "список держится: раз в минуту, DoH жив" 600 1 9 11
F=1; t "список сняли" 70 0 1 2
WARP_STATE=up; OPERA_STATE=on; F=0; t "выходы поднялись" 300 0 0 0
WARP_ENABLE=0; OPERA_ENABLE=0; WARP_STATE=off; OPERA_STATE=off; t "выходы выключены" 900 0 0 0
OPERA_ENABLE=1; OPERA_STATE=fail; t "только Opera, список" 500 1 2 9
Y=0; t "нет сети — пауза прежняя" 200 1 2 4; Y=1
DNS_DEGRADED=1; ZAPRET_WL=0; ZAPRET_WL_HITS=0; WARP_ENABLE=1; WARP_STATE=up; t "откат DNS — раз в минуту, как раньше" 130 1 2 3
DNS_DEGRADED=0; t "DoH ожил, WARP поднят — снимает" 10 0 0 0
DNS_ALT_UPS=https://1.1.1.1/dns-query; t "запасной по адресу" 130 1 2 3
DNS_ALT_UPS=""; DNS_UPS_ERR_TS=$NOW; t "ошибки основного — держит" 100 1 1 2
t "ошибок больше нет — снимает" 120 0 0 2
