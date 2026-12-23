# живой урезанный туннель warp9: те же функции модуля, шаг 12 с вместо 60; потом туннель с выбранным именем
. /data/local/tmp/tw_lib.sh; . /data/local/tmp/tw_capfn.sh; mkdir -p $V/c
WARP_DIR=$V/c; WARP_I1_ALT_FILE=$V/c/alt; WARP_MQ_NAME=masque; WARP_CF=1; WARP_IF=warp9; WARP_I1=$CAP; WARP_CUR=a; NET_KEY=n; WARP_SU_G=1; SUG_CMD="/system/bin/su 0 -g"; DNSPROXY_GID=3999; CURL_BIN=/system/bin/curl; echo "I1 = x" > $V/c/a.conf; rm -f $V/c/alt
log() { echo "$(date +%T) LOG $*"; }; warp_set_state() { :; }; warp_down() { DOWN=1; }
dl() { /system/bin/su 0 -g 3999 -c "/system/bin/curl -s -o /dev/null -m $1 --interface warp9 'https://speed.cloudflare.com/__down?bytes=40000000'" & }
go() { i=0; while [ $i -lt $1 ] && [ $DOWN = 0 ]; do warp_cap_tick $(date +%s) $(cat /sys/class/net/warp9/statistics/rx_bytes); echo "$(date +%T) rx=$(cat /sys/class/net/warp9/statistics/rx_bytes) N=$WARP_CAP_N TRY=$WARP_CAP_TRY"; [ $DOWN = 1 ] && break; [ $WARP_CAP_TRY = 0 ] && [ $i -gt 2 ] && [ "$2" = v ] && break; sleep 5; i=$((i+1)); done; }
live() { k=0; while [ $k -lt 4 ]; do up 9 $1 && [ "$(/system/bin/su 0 -g 3999 -c "/system/bin/curl -s -m 3 -o /dev/null -w '%{http_code}' --interface warp9 https://1.1.1.1/cdn-cgi/trace")" = 200 ] && return 0; echo "$1: без трафика, заново"; down 9; k=$((k+1)); done; return 1; }
down; DOWN=0; live $CAP || exit; WARP_TS=$(date +%s); dl 14; go 16; down 9
n=$(warp_i1_name); echo "выбрано: $n"; [ $DOWN = 1 ] || exit; DOWN=0
live $n || { echo "нет рукопожатия с $n"; down 9; exit; }; WARP_TS=$(date +%s); warp_i1_alt_keep; go 8 v; echo "файл: $(cat $V/c/alt)"; down 9
