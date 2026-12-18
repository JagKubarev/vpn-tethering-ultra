#!/system/bin/sh
# Стенд 18.12: загрузки Play к стойкам малого окна — без малого окна (свой nfqws2 на очереди $Q со стратегией v6, как в
# модуле, но без vt_wssize_ramp). Только uid Play ($PU), только напрямую ($W), только адреса стоек из VPN_YT_RAMP (снимок).
# YouTube и раздачу не трогает. Пакеты Play к стойкам с 1-го по 40-й — в свою очередь (NFQUEUE в mangle POSTROUTING
# завершает цепочку, до VPN_YT_RAMP они не доходят). Сам снимается через DUR с или по kill (trap).
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; NQ=$M/bin/nfqws2-arm64; Q=${Q:-213}; PU=${PU:-10134}; DUR=${DUR:-1800}
D=/data/local/tmp/pt; mkdir -p $D; echo $$ > $D/pid; O=$D/pt.log
W=$(grep '^wan=' $M/status | cut -d= -f2)
I="iptables -w 2 -t mangle"
HK="-o $W -p tcp --dport 443 -m owner --uid-owner $PU -j VPN_T_PL"
NP=""
clean() {
    [ -n "$NP" ] && kill $NP 2>/dev/null
    $I -D VPN_ZAPRET $HK 2>/dev/null
    $I -F VPN_T_PL 2>/dev/null; $I -X VPN_T_PL 2>/dev/null; $I -F VPN_T_PLQ 2>/dev/null; $I -X VPN_T_PLQ 2>/dev/null
    echo "$(date +%T) снято" >> $O; rm -f $D/pid
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && { echo "очередь $Q занята" >> $O; exit 1; }
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
ARGS=$( ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 "$Q" ) )
[ -n "$ARGS" ] || { echo "нет аргументов" >> $O; exit 1; }
set -f; $NQ $ARGS > $D/nq.log 2>&1 & NP=$!; set +f
w=0; while [ $w -lt 50 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/nq.log; do sleep 0.1; w=$((w + 1)); done
kill -0 $NP 2>/dev/null || { echo "nfqws2 не встал: $(head -c 300 $D/nq.log)" >> $O; exit 1; }
$I -N VPN_T_PLQ; $I -N VPN_T_PL
$I -A VPN_T_PLQ -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass
n=0; for r in $(iptables-save -t mangle | awk '$1 == "-A" && $2 == "VPN_YT_RAMP" { for (i = 3; i <= NF; i++) if ($i == "-d") print $(i + 1) }'); do
    $I -A VPN_T_PL -d $r -j VPN_T_PLQ; n=$((n + 1)); done
$I -I VPN_ZAPRET 1 $HK
echo "$(date +%T) стоек $n, nfqws2 pid $NP, wan $W" >> $O
end=$(( $(date +%s) + DUR ))
while [ "$(date +%s)" -lt $end ] && kill -0 $NP 2>/dev/null; do sleep 5; done
kill -0 $NP 2>/dev/null || echo "$(date +%T) nfqws2 упал" >> $O
