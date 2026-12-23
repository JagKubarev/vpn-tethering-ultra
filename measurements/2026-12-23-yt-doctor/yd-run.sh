# с компьютера: bash yd-run.sh ИМЯ РЕЖИМ [bare|full [АДРЕС]] — прогон, забрать, разобрать. Записи — в %TEMP%/yd (не в репозиторий)
export MSYS_NO_PATHCONV=1; H=$(cd "$(dirname "$0")" && pwd); O="$(cygpath -m "$TEMP")/yd/$1"; mkdir -p "$O"
adb push "$(cygpath -w "$H/yd.sh")" /data/local/tmp/vtyd.sh >/dev/null; adb shell "su -c 'sh /data/local/tmp/vtyd.sh $2 $3 $4'" | tr -d '\r' | tee "$O/run.txt"; grep -q ^END "$O/run.txt" || { echo "прогон не дошёл до конца — не разбираю"; exit 1; }
adb exec-out "su -c 'cd /data/local/tmp/vtyd && tar -cf - .'" > "$O/a.tar" && tar -xf "$(cygpath -u "$O/a.tar")" -C "$(cygpath -u "$O")" && rm "$O/a.tar"
python -I -X utf8 "$(cygpath -m "$H/yda.py")" "$O"
