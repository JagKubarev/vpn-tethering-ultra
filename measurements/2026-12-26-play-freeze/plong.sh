#!/system/bin/sh
# Длинные куски с gvt1: какая подделка в профиле загрузок Play замораживает поток. Файл публичный (Android Studio), стойку даёт redirector. Свои nfqws2, малое окно у всех.
# sh plong.sh СЕК КРУГОВ [адрес стойки]; варианты: метка+ack (как в модуле) | метка (1) | метка (2) | ack (2)
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; NP=""; T=/data/local/tmp/plong.$$; mkdir $T; chmod 777 $T; S=$1; R=$2
A=$(tr '\0' ' ' < /proc/$(pgrep -f "nfqws2.*--qnum=200" | head -1)/cmdline); H=${A%%--filter-tcp*}; F="--lua-desync=fake:blob=vt_v6_stun"
rl() { $I -t nat $1 OUTPUT -p tcp -m owner --gid-owner 3981-3984 -j RETURN; $I -t mangle $1 VPN_ZAPRET -p tcp -m owner --gid-owner 3981-3984 -j RETURN
 for n in 1 2 3 4; do $I -t mangle $1 POSTROUTING -p tcp --dport 443 -m owner --gid-owner 398$n -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 26$n --queue-bypass; done; }
trap 'rl -D 2>/dev/null; [ -n "$NP" ] && kill $NP 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP
for n in 1 2 3 4; do case $n in 1) f="$F:tcp_ts=-10000 $F:tcp_ack=-66000" ;; 2) f="$F:tcp_ts=-10000" ;; 3) f="$F:tcp_ts=-10000:repeats=2" ;; 4) f="$F:tcp_ack=-66000:repeats=2" ;; esac
 set -f; $(echo "$H" | sed "s/--qnum=200/--qnum=26$n/") --filter-tcp=443 --out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1 --payload=tls_client_hello $f --lua-desync=multisplit:pos=midsld > $T/nq$n 2>&1 & NP="$NP $!"; set +f; done
sleep 1.2; for p in $NP; do kill -0 $p 2>/dev/null || { tail -n 3 $T/nq*; exit 1; }; done; rl -I
u=$($M/bin/vtgid-arm64 3996 -c "curl -sk -m 8 -o /dev/null -w '%{redirect_url}' https://redirector.gvt1.com/edgedl/android/studio/install/2024.2.1.11/android-studio-2024.2.1.11-windows.exe"); h=${u#*://}; h=${h%%/*}
a=${3:-$(ping -c1 -W1 $h | head -1 | grep -oE '\([0-9.]+\)' | head -1 | tr -d '()')}; printf 'url = "%s"\n' "$u" > $T/k; chmod 644 $T/k; echo "стойка $a"
one() { # вариант начало подпись; размер файла раз в секунду — видно, когда поток замер. Перенаправление на другую стойку — следом (-L)
 rm -f $T/d$1; $M/bin/vtgid-arm64 398$1 -c "$M/bin/curl -s -k -L --http1.1 -m $S -r $2-$(($2+30000000)) --resolve $h:443:$a -K $T/k -o $T/d$1 -w '%{http_code} %{remote_ip} %{size_download} tls %{time_appconnect}\n'" > $T/o$1 2>/dev/null & q=$!
 b=""; i=0; while kill -0 $q 2>/dev/null && [ $i -lt $((S+1)) ]; do sleep 1; i=$((i+1)); x=$(stat -c %s $T/d$1 2>/dev/null); b="$b $(( ${x:-0} / 1024 ))"; done; wait $q; echo "$3 $(cat $T/o$1) | КБ по секундам:$b"; rm -f $T/d$1; }
r=0; while [ $r -lt $R ]; do r=$((r+1)); for v in 1:метка+ack 2:метка_1 4:ack_2 3:метка_2; do one ${v%%:*} $((r*31000000)) ${v#*:}; done; done
