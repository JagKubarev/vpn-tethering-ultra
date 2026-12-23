# Проба VPN Firefox на телефоне, модуль не трогает. sh fx.sh КОМАНДА
#  sync — список серверов без аккаунта; import — сессия Firefox из stdin; check — токен и остаток; up СТРАНА / down; test — сайты и скорость; wipe — удалить всё вместе с сессией
R=/data/local/tmp/vtfx; B=$R/fxpool; P=18095; VG=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; umask 077
CERT=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts
f() { $VG 3997 -c "cd $R; export HOME=$R VT_DNS=${VT_DNS:-1.1.1.1:53} SSL_CERT_DIR=$CERT; exec $B $*"; }   # группа Opera: мимо AdGuard и WARP
c() { $VG 3997 -c "curl -s -x socks5h://127.0.0.1:$P -m ${T:-12} $*" 2>/dev/null; }
d() { $VG 3997 -c "curl -s -m ${T:-12} $*" 2>/dev/null; }
case "$1" in
sync) f sync --root $R ;;
import) f import-credentials --root $R - ;;
check) f token-status --root $R | grep -viE 'email|uid|token"|jwt"'; f usage --root $R | grep -viE 'email|uid' ;;
up) : > $R/log; ( f run --root $R --rotator 127.0.0.1:$P --no-http --socks-base 21950 --http-rotator off --rotate-mode rr --limit 1 --countries ${2:-DE} --upstream-transport ${3:-h2} >> $R/log 2>&1 & )
    n=0; while [ $n -lt 25 ] && ! netstat -ltn | grep -q "127.0.0.1:$P "; do sleep 1; n=$((n+1)); done; echo "порт за $n с"; tail -n 4 $R/log | grep -viE 'email|uid' ;;
down) for p in $(pidof fxpool); do kill $p; done; sleep 1; pidof fxpool || echo остановлен ;;
test) c https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(loc|colo)='
    for u in https://www.example.com/ https://discord.com/ https://chatgpt.com/ https://4pda.to/ https://rutracker.org/ https://www.youtube.com/ https://www.instagram.com/ https://web.telegram.org/; do c -o /dev/null -w "'$u %{http_code} %{time_total} с, код %{exitcode}\n'" $u & done; wait
    for i in 1 2; do T=10; c -o /dev/null -w "'Firefox: %{speed_download} Б/с, %{size_download} Б\n'" "'https://speed.cloudflare.com/__down?bytes=50000000'"; d -o /dev/null -w "'напрямую: %{speed_download} Б/с, %{size_download} Б\n'" "'https://speed.cloudflare.com/__down?bytes=50000000'"; done ;;
wipe) sh $0 down; case "$R" in /data/local/tmp/vtfx) rm -rf /data/local/tmp/vtfx ;; esac; ls -d $R ;;
esac
