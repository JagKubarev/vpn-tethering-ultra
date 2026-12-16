#!/system/bin/sh
# 16.12 днём: вызывает ли автопроверка сторожа молчание фронтов API (ночью пачки 1–2 мин — только в минуты проверок).
# Час стенда gq.sh (фаза v: всё через v6) со сторожем выключенным (ZAPRET_WATCHDOG=0, с согласия Kubarev), потом сторож
# как был (unset = умолчание 1) и ещё час. Итоги: gqw0.txt (без сторожа), gqw1.txt (со сторожем). Стоп: touch $D/gqw.stop
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb
D=/data/local/tmp/dq1; L=$D/gqw.log
DUR=${DUR:-3600}
back() {
    sh $M/webctl.sh unset ZAPRET_WATCHDOG >> $L 2>&1; sh $M/webctl.sh apply >> $L 2>&1
    echo "$(date +%T) сторож возвращён: $(sh $M/webctl.sh conf | grep 'ZAPRET_WATCHDOG=')" >> $L
}
trap 'touch $D/gq.stop; back; exit 1' INT TERM HUP
rm -f $D/gqw.stop
echo "=== старт $(date '+%d.%m %T')" > $L
sh $M/webctl.sh set ZAPRET_WATCHDOG 0 >> $L 2>&1; sh $M/webctl.sh apply >> $L 2>&1
sleep 5; echo "$(date +%T) сторож: $(sh $M/webctl.sh conf | grep 'ZAPRET_WATCHDOG=') status zwd=$(grep '^zwd=' $M/status)" >> $L
PH=v DUR=$DUR STEP=10 O=$D/gqw0.txt sh $D/gq.sh
back
[ -f $D/gqw.stop ] && { echo "=== стоп $(date +%T)" >> $L; exit 0; }
sleep 5; echo "$(date +%T) status zwd=$(grep '^zwd=' $M/status)" >> $L
PH=v DUR=$DUR STEP=10 O=$D/gqw1.txt sh $D/gq.sh
echo "=== готово $(date '+%d.%m %T')" >> $L
