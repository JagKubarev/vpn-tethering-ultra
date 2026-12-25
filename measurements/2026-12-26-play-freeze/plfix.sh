#!/system/bin/sh
# Копия рабочего nfqws2 с одной разницей: gvt1.com без малого окна — STUN с меткой ×2 вместо нулевой подделки с ack. В неё — TCP 443 Play, загрузчика и гонки (3993).
M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5"; T=/data/local/tmp/plfix.log; NP=""
A=$(tr '\0' ' ' < /proc/$(pgrep -f "nfqws2.*--qnum=200" | head -1)/cmdline)
N="--new --filter-tcp=443 --filter-l7=tls --hostlist-domains=gvt1.com --payload=tls_client_hello --lua-desync=fake:blob=vt_v6_stun:repeats=2:tcp_ts=-10000:fool=fool_nots --lua-desync=multisplit:pos=midsld"
C=$(echo "$A" | sed "s/--qnum=200/--qnum=283/; s|--new --filter-tcp=443 --filter-l7=tls --hostlist-domains=googlevideo.com,gvt1.com|$N &|")
[ "$(echo "$C" | grep -o 'hostlist-domains=gvt1.com' | wc -l)" = 2 ] || { echo "профиль не вставлен" > $T; exit 1; }
rul() { for o in "--uid-owner 10134" "--uid-owner 10079" "--gid-owner 3993"; do $I -t mangle $1 VPN_ZAPRET -p tcp --dport 443 -m owner $o -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 283 --queue-bypass; done; }
trap 'rul -D 2>/dev/null; [ -n "$NP" ] && kill $NP 2>/dev/null' EXIT; trap 'exit 0' INT TERM HUP
set -f; $C > $T 2>&1 & NP=$!; set +f; sleep 1.5; kill -0 $NP 2>/dev/null || exit 1; rul -I; echo ГОТОВО >> $T; wait $NP
