D=/data/local/tmp/tw; mkdir -p $D/c; . /data/local/tmp/tw_capfn.sh
WARP_DIR=$D/c; WARP_I1_ALT_FILE=$D/c/alt; WARP_MQ_NAME=masque; ZAPRET_WL=0; WARP_CF=1; WARP_IF=warp9; WARP_I1=""; echo "I1 = x" > $D/c/a.conf
log() { echo "    LOG $*"; }; warp_set_state() { :; }; warp_down() { DOWN=1; }
ok=0; bad=0
chk() { if [ "$2" = "$3" ]; then ok=$((ok+1)); else bad=$((bad+1)); echo "  ПЛОХО $1: «$2», ждали «$3»"; fi; }
new() { rm -f $D/c/alt $D/c/.cap; WARP_CUR=a; NET_KEY=n1; WARP_TS=1000; WARP_CAP_KEY=""; WARP_CAP_TRY=0; WARP_CAP_N=0; T=1000; RX=0; P=0; DOWN=0; WARP_I1_ALT_N=0; WARP_I1_TRY=""; }
warp_cap_probe() { P=$((P+1)); WARP_CAP_RUN=$WARP_TS; [ -n "$SP" ] && echo "$WARP_TS $SP" > $WARP_DIR/.cap; }
t() { T=$((T+60)); RX=$((RX+$1*125*60)); warp_cap_tick $T $RX; }      # $1 — трафик, кбит/с
up() { DOWN=0; WARP_TS=$T; RX=0; warp_i1_alt_keep; }
new; SP=2700; t 0; t 0; t 0; chk "простой — замеров нет" $P 0
new; SP=9000; t 0; t 8000; t 20000; chk "быстрый — замеров нет" $P 0
new; SP=9000; t 0; t 2500; t 2500; t 2500; t 2500; chk "видео 2,5 на быстром — один замер" $P 1; chk "не снят" $DOWN 0
new; SP=900; t 0; t 2500; t 2500; t 2500; chk "плохая сеть — не трогаем" "$P $DOWN" "1 0"
new; SP=2700; t 0; t 2500; t 0; chk "один замер в полосе — рано" "$P $DOWN" "2 0"; t 0; chk "второй — смена" "$DOWN $(warp_i1_name)" "1 ya.ru"
up; SP=21000; t 0; t 0; t 0; chk "помогло" "$DOWN $WARP_CAP_TRY $(cat $D/c/alt)" "0 0 :ya.ru"
new; SP=2700; t 0; t 2500; t 0; t 0; up; t 0; t 0; t 0; t 2500; t 2500; t 2500; chk "не помогло — файла нет, больше не трогаем" "$DOWN $WARP_CAP_TRY $(cat $D/c/alt 2>/dev/null) $P" "0 0  4"
new; echo ":ozon.ru" > $D/c/alt; WARP_I1=""; SP=2700; t 0; t 2500; t 0; t 0; up; WARP_CUR=b; t 0; chk "другой конфиг до проверки — прежнее имя" "$(cat $D/c/alt)" ":ozon.ru"
new; SP=""; t 0; t 2500; t 0; t 0; t 0; t 0; chk "замер не вернулся — не виснем" "$([ -z "$WARP_CAP_RUN" ] && echo да) $DOWN" "да 0"
new; WARP_CUR=masque; SP=2700; t 0; t 2500; t 2500; chk "MASQUE" $P 0
new; ZAPRET_WL=1; t 0; t 2500; chk "белые списки" $P 0; ZAPRET_WL=0
new; WARP_I1=sip_pair; SP=2700; t 0; t 2500; t 0; t 0; chk "sip_pair -> ya.ru" "$(warp_i1_name)" ya.ru; WARP_I1=""
new; RX=3000000000; SP=2700; t 0; t 2500; t 0; t 0; chk "счётчик за 2^31" "$DOWN" 1
new; SP=3400; t 0; t 2500; t 0; t 0; up; SP=3700; t 0; t 0; t 0; chk "3,4 -> 3,7 — не помогло" "$DOWN $WARP_CAP_TRY $(cat $D/c/alt 2>/dev/null)" "0 0 "
echo "верно $ok, плохо $bad"
