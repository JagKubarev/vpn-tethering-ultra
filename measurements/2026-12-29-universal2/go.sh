# go.sh МЕТКА СЕРИЙНИК СПИСОК ЦЕЛИ КРУГОВ [переменные]
A="/c/Users/jagkubarev/AppData/Local/Android/Sdk/platform-tools/adb.exe"; export MSYS_NO_PATHCONV=1
$A -s $2 push u.lua uu.sh $3 $4 /data/local/tmp/un/ >/dev/null 2>&1
timeout 100 $A -s $2 shell "su -c 'cd /data/local/tmp/un; rm -f o; $6 sh uu.sh $3 $4 o $5; cat o'" > r-$1.txt; [ -s r-$1.txt ] || echo "$1: пусто"
