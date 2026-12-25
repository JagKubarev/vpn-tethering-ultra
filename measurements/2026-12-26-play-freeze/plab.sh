#!/system/bin/sh
# Настоящие загрузки Play через одно: «как сейчас» / «правка» (playwin.sh + playts.sh: мимо гонки, малое окно, одна подделка с меткой). plab.sh МАКС_СЕК пакеты…
# Ставит pl.sh (measurements/2026-12-24-play-load), удалить поставленное: sh pl.sh clean
cd /data/local/tmp; mx=$1; shift; b=0; L=vpn_tether.log
off() { for s in playts playwin; do p=$(pgrep -f "^sh /data/local/tmp/$s.sh"); [ -n "$p" ] && kill $p; done 2>/dev/null; sleep 1.5; }
trap off EXIT; trap 'exit 1' INT TERM HUP
for app in "$@"; do off; m="как сейчас"
 [ $b = 1 ] && { m="правка"; for s in playwin playts; do setsid sh /data/local/tmp/$s.sh >/dev/null 2>&1 </dev/null & done; sleep 4; [ $(iptables -t mangle -S POSTROUTING | grep -c "queue-num 283") = 3 ] || m="ПРАВКА НЕ ВСТАЛА"; }
 n0=$(grep -c "Play:" $L); echo "$m | $(sh /data/local/tmp/pl.sh $mx $app) | обрывов: запрос $(grep "Play:" $L | tail -n +$((n0+1)) | grep -c "без ответа"), на середине $(grep "Play:" $L | tail -n +$((n0+1)) | grep -c "на середине")"; b=$((1-b)); done
