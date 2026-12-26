#!/system/bin/sh
# Instagram глазами в волну: ждёт строку «правила стоят» в swap.log, перезапускает приложение, листает ленту, с 5-го снимка — рилсы, и снимает экран. Касается экрана, только пока в фокусе Instagram. igapp.sh ЖДАТЬ_СЕК
# igapp.sh 0 — сразу (прогрев: приложение откроет соединения, стенд запомнит адреса)
cd /data/local/tmp; P=com.instagram.android; foc() { dumpsys window | grep mCurrentFocus | grep -q $P; }; mkdir -p igs
n0=$(grep -c "правила стоят" swap.log); e=$(($(date +%s)+$1)); if [ $1 -gt 0 ]; then while [ "$(grep -c "правила стоят" swap.log)" = "$n0" ]; do [ $(date +%s) -ge $e ] && exit; sleep 1; done; sleep 3; fi
dumpsys power | grep -q mWakefulness=Awake || { input keyevent WAKEUP; sleep 1; }
am force-stop $P; sleep 1; am start -n $(cmd package resolve-activity --brief $P | tail -1) >/dev/null 2>&1; s=$(date +%s); echo "запуск $(date +%T)"; T=$(date +%H%M)
set -- $(wm size | tail -1 | grep -oE "[0-9]+" | tr "\n" " "); W=$1; H=$2
for i in 1 2 3 4 5 6 7 8 9 10; do sleep 5; foc || { echo "не Instagram в фокусе"; continue; }; screencap -p igs/$T-$i.png; echo "снимок $T-$i +$(($(date +%s)-s)) с"; [ $i = 4 ] && input tap $((W*325/1000)) $((H*942/1000)) || { [ $i -ge 2 ] && input swipe 600 1900 600 700 300; }; done; input keyevent HOME
