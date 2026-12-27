#!/system/bin/sh
# [SKIP="номера"] sw.sh — перейти на другую сохранённую Wi-Fi через экран настроек (13T): самая сильная из сохранённых, кроме текущей и уже бывших. Названия не печатает
W=/data/local/tmp/sw; mkdir -p $W; cur=$(cmd wifi status | sed -n 's/.*connected to "\(.*\)"$/\1/p' | head -1); echo "$cur" >> $W/was
dumpsys window | grep -q 'mCurrentFocus.*settings' || { am start -a android.settings.WIFI_SETTINGS >/dev/null 2>&1; sleep 2; }
uiautomator dump $W/u.xml >/dev/null 2>&1
cmd wifi list-networks | awk 'NR>1' | sed -E 's/^([0-9]+) +(.*[^ ]) +(wpa.*|open.*|owe.*)$/\1|\2/' | sort -u > $W/nl; cmd wifi list-scan-results > $W/sr
b=$(while IFS='|' read -r id n; do
  case " $SKIP " in *" $id "*) continue ;; esac; [ -n "$n" ] && ! grep -qxF "$n" $W/was || continue; l=$(grep -F "$n" $W/sr | awk '{print $3}' | sed 's/(.*//' | sort -rn | head -1); [ -n "$l" ] || continue
  p=$(tr '>' '\n' < $W/u.xml | grep -F "text=\"$n\"" | head -1 | sed -nE 's/.*bounds="\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]".*/\1 \2 \3 \4/p'); [ -n "$p" ] && echo "$l $id $p"
done < $W/nl | sort -rn | head -1); rm -f $W/u.xml $W/nl $W/sr
set -- $b; [ -n "$6" ] || { echo "другой сети на экране нет"; exit 1; }
echo "сеть id $2, уровень $1"; input tap $((($3 + $5) / 2)) $((($4 + $6) / 2))
