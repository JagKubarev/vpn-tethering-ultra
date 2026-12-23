#!/system/bin/sh
# Стенд 23.12: запасная попытка с 30 пакетами (warp_pre_up) — настоящий lib/warp.sh на warp9, рядом с живым демоном.
# Окно ТСПУ изображает iptables: рукопожатие WireGuard (IP-длина 176) от root к адресам WARP раньше W-го пакета потока — DROP.
# Чужое (маршруты групп, блок, цепочка, Telegram, уборка процессов) заменено пустышками; каталог сокета общий — не пересоздаём
[ "$(id -u)" = 0 ] || exit 1
T=/data/local/tmp/pu23; M=/data/adb/modules/vpn-to-hotspot-usb; MODULE_DIR=$T/m
ip=/system/bin/ip; iptables="/system/bin/iptables -w 5"; CURL_BIN=/system/bin/curl; SUG_CMD="su 0 -g"; DNSPROXY_GID=3999; CHECK_GID=3997
NFQWS2_BIN=$M/bin/nfqws2-arm64; AWG_BIN=$M/bin/awg-arm64; AWG_GO_BIN=$M/bin/amneziawg-go-arm64; TIMEOUT_CMD="timeout 5"
CONNTRACK_BIN=""; USQUE_BIN=""; ZAPRET_WL=0; VPN_TETHER_MODE=off; WARP_ENABLE=1; WARP_ENGINE=awg; WARP_STRICT=0; WARP_STICK=0
WARP_CONF=""; WARP_CHAIN=""; WARP_I1=ya.ru; NET_KEY=тест-А
log() { echo "[$(date +%T)] $*"; }
uptime_ms() { local u; read -r u _ < /proc/uptime; echo "${u%.*}${u#*.}0"; }
sed -e 's/^    rm -rf "\$WARP_SOCK_DIR"$/    :/' -e 's/if ! mkdir -m 700 "\$WARP_SOCK_DIR" 2>\/dev\/null; then/if false; then/' $MODULE_DIR/lib/warp.sh > $T/warp_t.sh
grep -q 'rm -rf "\$WARP_SOCK_DIR"' $T/warp_t.sh && { echo "сокет не обезврежен"; exit 1; }
. $T/warp_t.sh
WARP_IF=warp9; WARP_TABLE=2999; WARP_PREF=2960; WARP_DIR=$T/conf; WARP_RUN=$T/run; WARP_EP_FILE=$WARP_DIR/.endpoints; WARP_I1_ALT_FILE=$WARP_DIR/.alt
CHAIN_WARP_SRC=PU23_NONE
for f in warp_kill_strays warp_src_guard warp_chain_down warp_tg6_off warp_block_set warp_routes_off warp_routes_reconcile warp_tg6_reconcile \
    warp_kill_sockets phone_status_refresh net_identity_reconcile warp_ensure restart_flag_fresh warp_mq_start; do eval "$f() { :; }"; done
vpn_up_now() { return 1; }; wan_gone() { return 1; }
rule() { for n in 162.159.0.0/16 188.114.96.0/22; do $iptables -$1 OUTPUT $([ $1 = I ] && echo 1) ! -o warp+ -d $n -p udp -m owner --uid-owner 0 -m length --length 176 \
    -m connbytes --connbytes 0:$2 --connbytes-mode packets --connbytes-dir original -j DROP; done; }
W=""
clean() { [ -n "$W" ] && rule D $W; W=""; warp_down; }
trap 'clean; exit 0' INT TERM HUP
run() {   # до состояния up / брака / предела
    local t=$(date +%s)
    while [ $(( $(date +%s) - t )) -lt $1 ]; do warp_reconcile; [ "$WARP_STATE" = up ] || [ "$WARP_STATE" = fail ] && break; sleep 1; done
    echo "ИТОГ: $WARP_STATE, пакетов $WARP_PRE_NOW, адрес $WARP_EP_CUR, $(( $(date +%s) - t )) с"
}
echo "--- 1. без окна"; run 60; warp_down; WARP_STATE=off
echo "--- 2. окно 25 пакетов"; rm -f $WARP_EP_FILE; W=24; rule I 24; run 90
echo "--- 3. то же окно, переподключение: сразу 30"; warp_down; WARP_STATE=off; run 30; rule D 24; W=""
echo "--- 4. другая сеть, окна нет: снова 10"; NET_KEY=тест-Б; warp_down; WARP_STATE=off; run 30; warp_down; WARP_STATE=off
echo "--- 5. закрыто совсем"; W=100000; rule I $W; run 90
echo "--- 6. связь пропала посреди попытки с 30, потом сеть ожила (окна нет): должно быть снова 10"
warp_down; WARP_STATE=off; WARP_BAD=""; WARP_EP_FULL=0; WARP_RETRY_TS=0
warp_uplink() { [ "$WARP_PRE_NOW" = 10 ]; }
run 90; rule D $W; W=""; WARP_RETRY_TS=0; run 30
clean; echo "=== конец"
