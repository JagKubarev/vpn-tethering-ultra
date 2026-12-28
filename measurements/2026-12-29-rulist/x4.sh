WARP_X4_F=0              # IPv4 наружу через туннель (warp_exit4): промахов подряд
WARP_X4_TS=0             # когда из-за этого переподключали (0 — ещё нет: можно сразу)
WARP_X4_RETRY=120        # не помогло — повтор через 2 мин, дальше пауза растёт вдвое (до 30 мин), как у своего сервера
WARP_X4_WAIT=120
WARP_X4_NOTED=0          # «повторю» уже в журнале
warp_exit4_tick() {   # now
    # белые списки оператора: живой туннель не рвём — новый может не подняться
    [ "$WARP_CF" = 1 ] && [ -n "$WARP_LOC" ] && [ "$ZAPRET_WL" != 1 ] || return 0
    # всё идёт через свой сервер (ему нужен только UDP) или стоит под запретом — наружу из WARP никто не выходит
    if [ "$WARP_CH_STATE" = up ] || [ "$WARP_BLK_LVL" = 2 ]; then [ -n "$WARP_CH_SKIP_ON" ] || return 0; fi
    if warp_exit4; then
        [ "$WARP_X4_NOTED" = 1 ] && log "WARP: IPv4 через туннель снова открывается"
        WARP_X4_F=0; WARP_X4_NOTED=0
        [ $(($1 - WARP_TS)) -ge 600 ] && { WARP_X4_TS=0; WARP_X4_WAIT=$WARP_X4_RETRY; }
        return 0
    fi
    WARP_X4_F=$((WARP_X4_F + 1))
    if [ "$WARP_X4_F" -lt 2 ]; then
        WARP_CHECK_TS=$(( $(date +%s) - WARP_CHECK_SECS + 10 ))   # второй раз — через 10 с
        return 0
    fi
    if [ "$WARP_X4_TS" -gt 0 ]; then
        if [ $(($1 - WARP_X4_TS)) -lt "$WARP_X4_WAIT" ]; then
            [ "$WARP_X4_NOTED" = 1 ] || log "WARNING: WARP: $WARP_CUR — Cloudflare отвечает, а IPv4 дальше него не открывается и после переподключения — повторю через $((WARP_X4_WAIT / 60)) мин после прошлого"
            WARP_X4_NOTED=1
            return 0
        fi
        WARP_X4_WAIT=$((WARP_X4_WAIT * 2)); [ "$WARP_X4_WAIT" -gt 1800 ] && WARP_X4_WAIT=1800
    fi
    WARP_X4_TS=$1; WARP_X4_F=0; WARP_X4_NOTED=0
    warp_down "Cloudflare отвечает, а IPv4 дальше него не открывается — переподключаю"; warp_set_state off ""
    return 1
}

WARP_CF=1; WARP_LOC=DE; ZAPRET_WL=0; WARP_CH_STATE=off; WARP_BLK_LVL=0; WARP_CUR=masque; WARP_CHECK_SECS=60; now=100000; T0=$now
date() { echo $now; }
log() { echo "  +$(( (now-T0) )) c: $*"; }
warp_set_state() { :; }
warp_down() { echo "+$(( (now-T0)/60 )):$(( (now-T0)%60 )) переподключение, следующая пауза $WARP_X4_WAIT"; WARP_TS=$((now+15)); WARP_CHECK_TS=0; WARP_X4_F=0; }
warp_exit4() { eval "$OK"; }
run() { e=$((now+$1)); WARP_TS=${WARP_TS:-$now}; WARP_CHECK_TS=${WARP_CHECK_TS:-0}; while [ $now -lt $e ]; do now=$((now+2)); [ $now -lt $WARP_TS ] && continue; [ $((now-WARP_CHECK_TS)) -lt 60 ] && continue; WARP_CHECK_TS=$now; warp_exit4_tick $now; done; }
echo "== всегда мёртв, 2,5 часа"; OK=false; run 9000
echo "== каждая сессия живёт 10 с"; T0=$now; WARP_X4_TS=0; WARP_X4_WAIT=120; OK='[ $((now-WARP_TS)) -lt 10 ]'; run 2400
echo "== ожил, 9 мин живёт, умер: пауза не сброшена"; T0=$now; OK=true; WARP_TS=$now; run 540; echo "TS=$WARP_X4_TS пауза=$WARP_X4_WAIT"
echo "== живёт дальше 10 мин: сброс, следующий сбой — сразу"; run 180; echo "TS=$WARP_X4_TS пауза=$WARP_X4_WAIT"; T0=$now; OK=false; run 200
