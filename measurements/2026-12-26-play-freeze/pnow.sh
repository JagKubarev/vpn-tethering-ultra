#!/system/bin/sh
# Замирание загрузок gvt1 БЕЗ малого окна (профиль NFQWS_ARGS_CUSTOM). Публичные файлы Android Studio, каждый — со своей стойки или кэша YOTA; 4 приёма одновременно.
# sh pnow.sh СЕК СМЕЩЕНИЕ_МБ файл...; приёмы: 1 — как в модуле (ноль, плохой ack ×2), 2 — ноль с меткой ×2, 3 — STUN с меткой ×2, 4 — ноль с seq ×2; разрез у всех один
M=/data/adb/modules/vpn-to-hotspot-usb; V=$M/bin/vtgid-arm64; I="iptables -w 5"; NP=""; T=/data/local/tmp/pnow.$$; mkdir $T; chmod 777 $T; S=$1; O=$(($2*1048576)); shift 2; E=$(($(date +%s)+75))
A=$(tr '\0' ' ' < /proc/$(pgrep -f "nfqws2.*--qnum=200" | head -1)/cmdline); H=${A%%--filter-tcp*}; Z="--lua-desync=fake:blob=0x00000000"
rl() { $I -t nat $1 OUTPUT -p tcp -m owner --gid-owner 3981-3984 -j RETURN; $I -t mangle $1 VPN_ZAPRET -p tcp -m owner --gid-owner 3981-3984 -j RETURN
 for n in 1 2 3 4; do $I -t mangle $1 POSTROUTING -p tcp --dport 443 -m owner --gid-owner 398$n -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 26$n --queue-bypass; done; }
trap 'rl -D 2>/dev/null; [ -n "$NP" ] && kill $NP 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP
for n in 1 2 3 4; do case $n in 1) f="$Z:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots" ;; 2) f="$Z:tcp_ts=-10000:repeats=2" ;; 3) f="--lua-desync=fake:blob=vt_v6_stun:tcp_ts=-10000:repeats=2" ;; 4) f="$Z:tcp_seq=-10000:repeats=2" ;; esac
 set -f; $(echo "$H" | sed "s/--qnum=200/--qnum=26$n/") --filter-tcp=443 --filter-l7=tls --payload=tls_client_hello $f --lua-desync=multisplit:pos=midsld > $T/nq$n 2>&1 & NP="$NP $!"; set +f; done
sleep 1.2; for p in $NP; do kill -0 $p 2>/dev/null || { tail -n 3 $T/nq*; exit 1; }; done; rl -I
# конечные ссылки (после всех перенаправлений) — через модуль, разом; берём только ответившие 206, по одной на адрес
j=0; for f in "$@"; do j=$((j+1)); ( $V 3996 -c "curl -skL -m 9 -r 0-999 -o /dev/null -w '%{http_code} %{remote_ip} %{url_effective}\n' https://redirector.gvt1.com/edgedl/android/studio/$f" > $T/u$j ) & w="$w $!"; done; wait $w
cat $T/u[0-9]* | awk '{print $1, $2}' | sort | uniq -c | tr '\n' ';'; echo; cat $T/u[0-9]* | awk '$1 == 206 && $2 !~ /^188\.170\./ && !z[$2]++' > $T/ok
# ONLY='рег. выражение адресов': только эти стойки, по кругу до конца времени
[ -n "$ONLY" ] && { grep -E " ($ONLY) " $T/ok > $T/ok1; cat $T/ok1 $T/ok1 $T/ok1 $T/ok1 > $T/ok; }
while read -r c a u; do O=$((O+7000000)); [ $(date +%s) -lt $E ] || break; h=${u#*://}; h=${h%%/*}; printf 'url = "%s"\n' "$u" > $T/k; chmod 644 $T/k; w=""
 for n in 1 2 3 4; do : > $T/b$n; rm -f $T/d$n; $V 398$n -c "$M/bin/curl -s -k --http1.1 -m $S -r $((O+n*20000000))-$((O+n*20000000+60000000)) --resolve $h:443:$a -K $T/k -o $T/d$n -w '%{http_code} %{size_download} %{time_appconnect}'" > $T/o$n 2>/dev/null </dev/null & w="$w $!"; done
 i=0; while [ $i -lt $S ]; do sleep 1; i=$((i+1)); for n in 1 2 3 4; do x=$(stat -c %s $T/d$n 2>/dev/null); echo "$(( ${x:-0} / 1024 ))" >> $T/b$n; done; [ $i = 4 ] && [ $(cat $T/b? | sort -n | tail -1) = 0 ] && { kill $w 2>/dev/null; pkill -g 3981,3982,3983,3984 curl 2>/dev/null; break; }; done; wait $w 2>/dev/null
 for n in 1 2 3 4; do echo "$a $n $(cat $T/o$n) | $(tr '\n' ' ' < $T/b$n)"; rm -f $T/d$n; done; done < $T/ok
