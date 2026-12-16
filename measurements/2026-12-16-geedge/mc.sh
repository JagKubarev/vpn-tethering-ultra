#!/system/bin/sh
# Ловушка фаз Меты 16.12 (не часть модуля). Раз в STEP с — TLS через свою v6 (nfqws2, очередь 209) к каждой цели.
# Провал у цели — сразу набор: повтор v6, без обхода, TLS к тому же адресу с именем example.com (адрес жив без имени?),
# HTTP :80 с Host example.com и с именем, TCP 443, через WARP (warp0). Контроль: x.com (Cloudflare) через v6, ya.ru напрямую.
# Группы: 3985 — через свою v6, 3983 — мимо обхода; биты connmark 0x00400000 (стенд), 0x00200000 (в очередь).
# Стоп: touch $D/mc.stop; сам — через DUR с или при заряде < BMIN (10%). Итог: $O
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb
D=/data/local/tmp/dq1; O=${O:-$D/mc.txt}
W=$(grep '^wan=' $M/status | cut -d= -f2)
CA=/apex/com.android.conscrypt/cacerts
Q=209; GV=3985; GZ=3983; VG=$M/bin/vtgid-arm64; NQ=$M/bin/nfqws2-arm64
STEP=${STEP:-60}; DUR=${DUR:-14400}
TG=${TG:-"www.facebook.com@31.13.72.36 www.facebook.com@157.240.0.35 www.instagram.com@57.144.74.34 www.instagram.com@157.240.205.174 x.com@172.66.0.227"}
CB="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"
NFQ="-m connmark --mark 0x00200000/0x00200000 -p tcp --dport 443 $CB -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
IN="-m connmark --mark 0x00200000/0x00200000 -p tcp --sport 443 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -j NFQUEUE --queue-num $Q --queue-bypass"
NP=""
rules() {   # -I|-D
    for g in $GV $GZ; do
        iptables -w 2 -t nat $1 OUTPUT -m owner --uid-owner 0 --gid-owner $g -j RETURN
        iptables -w 2 -t mangle $1 OUTPUT -m owner --uid-owner 0 --gid-owner $g -j CONNMARK --set-xmark 0x00400000/0x00400000
    done
    iptables -w 2 -t mangle $1 OUTPUT -m owner --uid-owner 0 --gid-owner $GV -j CONNMARK --set-xmark 0x00200000/0x00200000
    iptables -w 2 -t mangle $1 VPN_ZAPRET -m connmark --mark 0x00400000/0x00400000 -j RETURN
    iptables -w 2 -t mangle $1 POSTROUTING $NFQ
    iptables -w 2 -t mangle $1 PREROUTING $IN
}
first_ok() {   # наши правила стоят и выше чужих
    iptables -w 2 -t mangle -C VPN_ZAPRET -m connmark --mark 0x00400000/0x00400000 -j RETURN 2>/dev/null || return 1
    iptables -w 2 -t nat -S OUTPUT | grep -nE "gid-owner $GV -j RETURN|ADGUARD" | head -1 | grep -q gid-owner || return 1
    iptables -w 2 -t mangle -C POSTROUTING $NFQ 2>/dev/null || return 1
}
ensure() { first_ok || { rules -D 2>/dev/null; rules -I 2>/dev/null; echo "$(date +%T) правила заново" >> $O; }; }
clean() { [ -n "$NP" ] && kill $NP 2>/dev/null; rules -D 2>/dev/null; }
trap clean EXIT; trap 'exit 1' INT TERM HUP
grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue && { echo "очередь $Q занята" >> $O; exit 1; }
FS=$(sh $M/service.sh --get ZAPRET2_FAKE_SNI 2>/dev/null)
V6=$( ( ZAPRET2_DIR="$M/zapret2"; ZAPRET2_FAKE_SNI=$FS; . $M/lib/zapret.sh; zapret2_scan_args vt_soft_crck_v6 "$Q" ) )
[ -n "$V6" ] || { echo "нет аргументов v6" >> $O; exit 1; }
set -f; $NQ $V6 > $D/mc-nq.log 2>&1 & NP=$!; set +f
sleep 1; kill -0 $NP 2>/dev/null || { echo "nfqws2 не встал: $(head -c 300 $D/mc-nq.log)" >> $O; exit 1; }
rules -I
tls() {   # группа имя адрес [интерфейс] -> код время
    $VG $1 -c "curl -s -o /dev/null -m 6 --interface ${4:-$W} --capath $CA --resolve $2:443:$3 -w '%{http_code} %{time_appconnect}' https://$2/" 2>/dev/null
}
tlsx() { $VG $GZ -c "curl -sk -o /dev/null -m 6 --interface $W --resolve example.com:443:$1 -w '%{http_code} %{time_appconnect}' https://example.com/" 2>/dev/null; }
http() { $VG $GZ -c "curl -s -o /dev/null -m 6 --interface $W -H 'Host: $2' -w '%{http_code}' http://$1/" 2>/dev/null; }
tcp() { $VG $GZ -c "/data/adb/ksu/bin/busybox nc -w 4 -z $1 443" 2>/dev/null && echo ok || echo x; }
ok() { case "$1" in 000*|"") return 1 ;; esac; return 0; }
rm -f $D/mc.stop
echo "=== старт $(date '+%d.%m %T') STEP=$STEP цели: $TG" >> $O
t0=$(date +%s); last_res=0
while [ $(( $(date +%s) - t0 )) -lt $DUR ] && [ ! -f $D/mc.stop ]; do
    W=$(grep '^wan=' $M/status | cut -d= -f2)
    ensure
    now=$(date +%s)
    [ $((now - last_res)) -ge 1800 ] && { echo "$(date +%T) имена: $(H='www.facebook.com www.instagram.com' sh $D/res.sh 2>/dev/null | tr '\n' ';')" >> $O; last_res=$now; }
    n=0
    ps=""; for t in $TG; do n=$((n + 1)); tls $GV ${t%@*} ${t#*@} > $D/mc.r.$n & ps="$ps $!"; done
    y=$($VG $GZ -c "curl -sk -o /dev/null -m 6 --interface $W -w '%{http_code}' https://77.88.55.242/" 2>/dev/null)
    wait $ps   # не голый wait: ждал бы и nfqws2
    line="$(date +%T) $W ya=$y"; n=0; bad=""
    for t in $TG; do n=$((n + 1)); r=$(cat $D/mc.r.$n); line="$line | ${t%%.com*}@${t#*@} $r"; ok "$r" || bad="$bad $t"; done
    echo "$line" >> $O
    for t in $bad; do
        h=${t%@*}; ip=${t#*@}
        echo "$(date +%T)   провал $h@$ip: v6 $(tls $GV $h $ip) · без обхода $(tls $GZ $h $ip) · TLS example.com $(tlsx $ip) · HTTP Host example $(http $ip example.com) / имя $(http $ip $h) · TCP $(tcp $ip) · WARP $(tls $GZ $h $ip warp0)" >> $O
    done
    b=$(cat /sys/class/power_supply/battery/capacity 2>/dev/null)
    [ -n "$b" ] && [ "$b" -lt ${BMIN:-10} ] && { echo "$(date +%T) заряд $b% — стоп" >> $O; break; }
    s=$((STEP - ($(date +%s) - now))); [ $s -gt 0 ] && sleep $s
done
echo "=== конец $(date '+%d.%m %T')" >> $O
