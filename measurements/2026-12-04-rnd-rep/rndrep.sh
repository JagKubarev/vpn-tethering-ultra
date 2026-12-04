#!/system/bin/sh
# Стенд 04.12: текущая стратегия (nfqws2, своя очередь) — сайты N кругов обычным и большим ClientHello, как подбор
M=/data/adb/modules/vpn-to-hotspot-usb
D=/data/local/tmp/vtsim; O=$D/rndrep.txt
W=$(grep '^wan=' $M/status | cut -d= -f2)
CA=/apex/com.android.conscrypt/cacerts
Q=${Q:-209}; G=3986; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
S2=${S2:-rnd_alt_fake_rep2}; N=${N:-10}
SITES="discord.com rutracker.org www.facebook.com x.com www.linkedin.com"
CB="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"
MK="-o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000"
NFQ="-o $W -m connmark --mark 0x08000000/0x08000000 -p tcp --dport 443 $CB -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
IN="-i $W -m connmark --mark 0x08000000/0x08000000 -p tcp --sport 443 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -j NFQUEUE --queue-num $Q --queue-bypass"
clean() {
    [ -n "$NP" ] && kill $NP 2>/dev/null
    iptables -w 2 -t mangle -D POSTROUTING $NFQ 2>/dev/null; iptables -w 2 -t mangle -D PREROUTING $IN 2>/dev/null
    iptables -w 2 -t mangle -D VPN_ZAPRET -m connmark --mark 0x08000000/0x08000000 -j RETURN 2>/dev/null
    iptables -w 2 -t mangle -D OUTPUT $MK 2>/dev/null
    iptables -w 2 -t nat -D OUTPUT -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN 2>/dev/null
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O
iptables -w 2 -t nat -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN
iptables -w 2 -t mangle -I OUTPUT 1 $MK
iptables -w 2 -t mangle -I VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN
iptables -w 2 -t mangle -I POSTROUTING 1 $NFQ
iptables -w 2 -t mangle -I PREROUTING 1 $IN
ipof() {
    case "$1" in *facebook.com) u="https://8.8.8.8/resolve?name=$1&type=A&edns_client_subnet=185.15.56.0/24" ;; *) u="https://1.1.1.1/dns-query?name=$1&type=A" ;; esac
    $VG $G -c "curl -s -m 6 --capath $CA -H accept:application/dns-json '$u'" | grep -oE '"data":"[0-9.]+"' | head -1 | grep -oE '[0-9.]+'
}
{ for h in $SITES; do echo "$h $(ipof $h)"; done; echo "www.facebook.com 157.240.205.35"; } > $D/rndrep.ips
cat $D/rndrep.ips >> $O
BIG=""; for g in X25519Kyber768Draft00:X25519 X25519MLKEM768:X25519; do $VG $G -c "curl -s -o /dev/null -m 6 --curves $g --interface $W --capath $CA https://ya.ru/" 2>/dev/null && { BIG="$g"; break; }; done
echo "BIG=$BIG стратегия=$S2" >> $O
A2=$(ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null); . $M/lib/zapret.sh; zapret2_scan_args "$S2" "$Q")
set -f; $NQ $A2 > $D/rndrep-nq.log 2>&1 & NP=$!; set +f
i=0; while [ $i -lt 30 ] && ! grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
kill -0 $NP 2>/dev/null || { echo "nfqws2 не встал" >> $O; exit 1; }
one() {   # имя адрес [кривые]
    $VG $G -c "curl -s -o /dev/null -m 6 --interface $W --capath $CA ${3:+--curves $3} --resolve $1:443:$2 -w '%{http_code} %{time_total}' https://$1/; echo \" \$?\"" 2>/dev/null | tr -d '\n'
}
k=1
while [ $k -le $N ]; do
    while read -r h ip; do
        one $h $ip > $D/rr.n & p1=$!
        [ -n "$BIG" ] && { one $h $ip $BIG > $D/rr.b & p2=$!; }
        wait $p1 $p2
        echo "$(date +%T) $k $h обычный: $(cat $D/rr.n) | большой: $(cat $D/rr.b 2>/dev/null)" >> $O
    done < $D/rndrep.ips
    k=$((k + 1))
done
echo "готово $(date +%T)" >> $O
