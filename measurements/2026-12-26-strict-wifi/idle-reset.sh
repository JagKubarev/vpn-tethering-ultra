# простой 45 с в волну: A — модульный vpn-tether.lua, B — новый (/data/local/tmp/idle.lua). Запуск: sh idle-reset.sh 185.15.59.240 185.15.59.224; потом адреса поменять
p=$(cat /data/local/tmp/vpn_tether_zscan.pid 2>/dev/null); [ -n "$p" ] && kill -0 $p 2>/dev/null && { echo "идёт проверка модуля"; exit 1; }
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; W=$(sed -n 's/^wan=//p' $M/status); I="iptables -w 3 -t mangle"; D=/data/local/tmp/id2; mkdir -p $D; NP=""; L=$M/zapret2/lua; B=$M/zapret2/blobs
grep -qE "^ *(204|209) " /proc/net/netfilter/nfnetlink_queue && { echo "очередь занята"; exit 1; }
NT="OUTPUT -m owner --uid-owner 0 -p tcp -d 185.15.59.0/24 -j RETURN"
MK="OUTPUT -m owner --uid-owner 0 ! --gid-owner 3999 -d 185.15.59.0/24 -j CONNMARK --set-xmark 0x08000000/0x08000000"
RT="VPN_ZAPRET -m connmark --mark 0x08000000/0x08000000 -j RETURN"
rq() { echo "POSTROUTING -o $W -d $1 -m connmark --mark 0x08000000/0x08000000 -p tcp --dport 443 -m length --length 53:65535 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $2 --queue-bypass"; }
off() { iptables -w 3 -t nat -D $NT; $I -D $MK; $I -D $RT; $I -D $(rq $IA 204); $I -D $(rq $IB 209); [ -n "$NP" ] && kill $NP; rm -rf $D; } 2>/dev/null
IA=$1; IB=$2
dir() { for j in 1 2 3; do $C -sk -o /dev/null -m 4 --interface $W --resolve ya.ru:443:$1 -w '%{time_appconnect} ' https://ya.ru/ & done; }
iptables -w 3 -t nat -I $NT; $I -I $MK; $I -I $RT; trap off EXIT; trap 'exit 1' INT TERM HUP
echo "$(date +%T) прямо (0 = закрыт): $IA $(dir $IA; wait) | $IB $(dir $IB; wait)"
$I -I $(rq $IA 204); $I -I $(rq $IB 209)
up() { $M/bin/nfqws2-arm64 --qnum=$1 --uid=0:3998 --bind-fix4 --debug=@$D/nq$1 --lua-init=@$L/zapret-lib.lua --lua-init=@$L/zapret-antidpi.lua --lua-init=@$L/zapret-auto.lua --lua-init=@$L/custom_funcs.lua --lua-init=@$2 --blob=mx:@$B/tls_clienthello_max_ru.bin --filter-tcp=443 --payload=all --lua-desync=vt_long_reset --payload=tls_client_hello --lua-desync=vt_long_hello:blob=mx:len=4000:tcp_ts=-10000:fool=fool_nots:repeats=2 >$D/out$1 2>&1 & NP="$NP $!"; }
up 204 $L/vpn-tether.lua; up 209 /data/local/tmp/idle.lua; sleep 1; kill -0 $NP || cat $D/out*
F=https://ru.wikipedia.org/static/favicon/wikipedia.ico
one() { echo "$1: $($C -sk -m 8 --http1.1 --interface $W --resolve ru.wikipedia.org:443:$2 -A "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/140.0 Mobile" --rate 80/h -w '%{http_code}/%{time_total}/соед+%{num_connects} ' -o /dev/null $F -o /dev/null $F)"; }
P=""; for k in 1 2 3 4 5 6; do one "A сейчас " $IA & P="$P $!"; one "B простой" $IB & P="$P $!"; done; for q in $P; do wait $q; done
echo "сбросов: A $(grep -c 'vt_long_reset: ' $D/nq204) B $(grep -c 'vt_long_reset: ' $D/nq209)"; grep -hiE 'lua.*error|error.*lua' $D/nq20* | head -3
kill $NP; NP=""; $I -D $(rq $IA 204) 2>/dev/null; $I -D $(rq $IB 209) 2>/dev/null; $I -D $RT; $I -I $RT
echo "$(date +%T) прямо: $IA $(dir $IA; wait) | $IB $(dir $IB; wait)"
