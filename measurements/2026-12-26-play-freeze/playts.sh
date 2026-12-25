#!/system/bin/sh
# стенд: загрузки Play — своей копией nfqws2 (очередь 283), малое окно + одна подделка с меткой времени, без подделки ack; 12 минут, снимает за собой
cd /data/local/tmp; I="iptables -w 5 -t mangle"; P0=$(pgrep -f "nfqws2.*--qnum=200" | head -1)
B=$(tr '\0' '\n' < /proc/$P0/cmdline | head -1); C=$(tr '\0' '\n' < /proc/$P0/cmdline | sed 1d | sed '/^--new/,$d;/^--filter/,$d' | grep -vE "^--(qnum|daemon|pidfile|debug)" | tr '\n' ' ')
R="POSTROUTING -p tcp --dport 443 -m owner --uid-owner 10134"; N="74.125.0.0/17 173.194.0.0/17 173.194.128.0/17"
mrl() { for n in $N; do $I $1 $R -d $n -j NFQUEUE --queue-num 283 --queue-bypass; done; }
trap 'mrl -D 2>/dev/null; [ -n "$P" ] && kill $P 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
echo "$B $C" > playts.log
$B $C --qnum=283 --filter-tcp=443 --hostlist-domains=gvt1.com --out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1 --payload=tls_client_hello --lua-desync=fake:blob=vt_v6_stun:tcp_ts=-10000 --lua-desync=multisplit:pos=midsld --new --filter-tcp=443 --out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1 --payload=tls_client_hello --lua-desync=fake:blob=vt_v6_stun:tcp_ts=-10000 --lua-desync=multisplit:pos=midsld >> playts.log 2>&1 & P=$!
sleep 1.5; kill -0 $P 2>/dev/null || { echo "движок не встал" >> playts.log; exit 1; }; mrl -I; echo встал >> playts.log; sleep 720 & wait $!
