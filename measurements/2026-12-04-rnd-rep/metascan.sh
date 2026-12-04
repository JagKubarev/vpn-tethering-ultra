#!/system/bin/sh
# Стенд 04.12: A/B стратегий nfqws2, по кругу, каждый круг — свежий nfqws2 (как подбор), очередь 209, gid 3986.
# Порядок в паре чередуется (позиция «первой» не на одной стратегии). Пишем код, время и rc каждого curl.
M=/data/adb/modules/vpn-to-hotspot-usb
D=/data/local/tmp/vtsim; O=$D/metascan.txt
W=$(grep '^wan=' $M/status | cut -d= -f2)
CA=/apex/com.android.conscrypt/cacerts
Q=209; G=3986; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
ST=${ST:-"rnd_alt_fake_rep2 rnd_rep2_bs rnd_rep2_ack rnd_rep2_ts1 rnd_rep2_noack rnd_rep2_clone"}; N=${N:-3}
SITES=${SITES:-"discord.com gateway.discord.gg rutracker.org www.facebook.com x.com www.linkedin.com"}
CB="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"
MK="-o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000"
NFQ="-o $W -m connmark --mark 0x08000000/0x08000000 -p tcp --dport 443 $CB -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
IN="-i $W -m connmark --mark 0x08000000/0x08000000 -p tcp --sport 443 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -j NFQUEUE --queue-num $Q --queue-bypass"
NP=""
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
# адреса Меты: www.facebook.com / www.instagram.com у Google DoH с ECS разных стран
dohip() { $VG $G -c "curl -s -m 6 --capath $CA -H accept:application/dns-json 'https://8.8.8.8/resolve?name=$1&type=A${2:+&edns_client_subnet=$2}'" | grep -oE '"data":"[0-9.]+"' | grep -oE '[0-9.]+'; }
for n in www.facebook.com www.instagram.com; do
    for e in "" 185.15.56.0/24 5.255.255.0/24 46.4.0.0/24 80.67.0.0/24 89.187.160.0/24 31.13.0.0/24 1.0.0.0/24 8.8.8.0/24 103.0.0.0/24 200.0.0.0/24 41.0.0.0/24; do
        dohip $n $e | head -2 | sed "s#\$# $n ${e:-без}#"
    done
done | awk '!s[$1]++' > $D/meta.ips
echo "адресов: $(wc -l < $D/meta.ips)" >> $O
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
args() { ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args "$1" "$Q" ); }
AR=$(args ${S:-rnd_rep2_ts1k})
set -f; $NQ $AR > $D/metascan-nq.log 2>&1 & NP=$!; set +f
i=0; while [ $i -lt 30 ] && kill -0 $NP 2>/dev/null && ! grep -q copy_packet $D/metascan-nq.log; do sleep 0.1; i=$((i + 1)); done
# 1) TCP; 2) TLS с чужим именем (example.com) — без обхода метки нет, имя не закрыто: проходит = адрес жив;
# 3) настоящее имя через стратегию
while read -r ip n e; do
    t=$($VG $G -c "curl -s -o /dev/null -m 4 --interface $W -w '%{time_connect}' telnet://$ip:443" 2>/dev/null)
    x=$($VG $G -c "curl -sk -o /dev/null -m 5 --interface $W --connect-to example.com:443:$ip:443 -w '%{time_appconnect}' https://example.com/" 2>/dev/null)
    r=$($VG $G -c "curl -s -o /dev/null -m 6 --interface $W --capath $CA --resolve $n:443:$ip -w '%{http_code}/%{time_appconnect}' https://$n/" 2>/dev/null)
    echo "$(date +%T) $ip $n ECS:$e tcp=$t tls-чужое=$x стратегия=$r" >> $O
done < $D/meta.ips
echo "готово $(date +%T)" >> $O
