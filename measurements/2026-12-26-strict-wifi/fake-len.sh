sc() { p=$(cat /data/local/tmp/vpn_tether_zscan.pid 2>/dev/null); [ -n "$p" ] && kill -0 $p 2>/dev/null; }
i=0; while sc && [ $i -lt 100 ]; do sleep 2; i=$((i+1)); done; sc && { echo "проверка обхода не кончилась"; exit 1; }; echo "ждал проверку $((i*2)) с"
M=/data/adb/modules/vpn-to-hotspot-usb; C=$M/bin/curl; L=$M/zapret2/lua; B=$M/zapret2/blobs; Q=204; D=/data/local/tmp/flen; mkdir -p $D; W=$(sed -n "s/^wan=//p" $M/status); NP=""; TP=""
IP=77.111.247.19
MK="-m owner --uid-owner 0 ! --gid-owner 3999 -j CONNMARK --set-xmark 0x08000000/0x08000000"
R1="VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN"
R2="-o $W -m connmark --mark 0x08000000/0x08000000 -p tcp --dport 443 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
I="iptables -w 3 -t mangle"
off() { iptables -w 3 -t nat -D OUTPUT -m owner --uid-owner 0 -p tcp -j RETURN; [ -n "$NP" ] && kill $NP; [ -n "$TP" ] && kill $TP; $I -D POSTROUTING $R2; $I -D ${R1% 1 *} ${R1#* 1 }; $I -D OUTPUT $MK; } 2>/dev/null
trap off EXIT; trap 'exit 1' INT TERM HUP
iptables -w 3 -t nat -I OUTPUT 1 -m owner --uid-owner 0 -p tcp -j RETURN; $I -I OUTPUT 1 $MK; $I -I $R1; $I -I POSTROUTING 1 $R2
{ cat $B/tls_clienthello_max_ru.bin; head -c 1336 /dev/zero; } > $D/mx2k.bin
one() { # X -> "код:подтверждено_сервером"
  tcpdump -i $W -nn -U -w $D/p.pcap "tcp and host $IP" >/dev/null 2>&1 & TP=$!; sleep 0.5
  h=$(head -c $1 /dev/zero | tr '\0' 'a')
  c=$($C -s -m 5 --proxy-insecure --interface $W --resolve eu0.sec-tunnel.com:443:$IP -x https://eu0.sec-tunnel.com:443 -H "X-Pad: $h" -o /dev/null -w '%{http_code}' http://example.com/ 2>/dev/null)
  sleep 0.3; kill $TP; wait $TP 2>/dev/null; TP=""
  a=$(tcpdump -nn -S -r $D/p.pcap 2>/dev/null | awk -v ip=$IP '$3 !~ ip && /Flags \[S\]/ && isn == "" { for (i = 1; i <= NF; i++) if ($i == "seq") { v = $(i+1); sub(/,/, "", v); isn = v }; src = $3 }
      $3 ~ ip && $5 == src":" && / ack / { for (i = 1; i <= NF; i++) if ($i == "ack") { v = $(i+1); sub(/,/, "", v); d = v - isn - 1; if (d > m) m = d } } END { print m + 0 }')
  printf '%s:%s ' "$c" "${a:-0}"; }
v() { n="$1"; shift; NP=""
 if [ $# -gt 0 ]; then $M/bin/nfqws2-arm64 --qnum=$Q --uid=0:3998 --bind-fix4 --lua-init=@$L/zapret-lib.lua --lua-init=@$L/zapret-antidpi.lua --lua-init=@$L/zapret-auto.lua --lua-init=@$L/custom_funcs.lua --lua-init=@$L/vpn-tether.lua --blob=mx:@$B/tls_clienthello_max_ru.bin --blob=mx2k:@$D/mx2k.bin --filter-tcp=443 "$@" > $D/nq 2>&1 & NP=$!
  i=0; while ! grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done; kill -0 $NP 2>/dev/null || { echo "$n: nfqws2 не встал: $(tail -1 $D/nq)"; return; }; fi
 l="$n:"; for x in $XS; do l="$l  X$x="; for j in 1 2; do l="$l$(one $x)"; done; done; sc && l="$l [ШЛА ПРОВЕРКА]"; echo "$l"
 [ -n "$NP" ] && kill $NP; NP=""; sleep 0.4; }
LH="--payload=tls_client_hello --lua-desync=vt_long_hello:len=4000:tcp_ts=-10000:fool=fool_nots"
echo "wan $W"
XS="100"; v "без обхода"
XS="${XS_ALL:-1500 2500 3000 3500}"
v "664×2" $LH:blob=mx:repeats=2
v "664×1" $LH:blob=mx:repeats=1
v "664×4" $LH:blob=mx:repeats=4
v "2000×2" $LH:blob=mx2k:repeats=2
