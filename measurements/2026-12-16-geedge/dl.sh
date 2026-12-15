#!/system/bin/sh
# Стенд 16.12 (Geedge: недооткрытый поток 10 с, без SYN не заводится): TCP открыт, ClientHello уходит через
# 0/5/12/20 с. Без обхода: соединения помечены и идут мимо очереди демона и AdGuard (gid 3986).
# Успех — сервер ответил TLS (первый байт 16). Пишем размер ответа, первый байт и stderr nc.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb
D=/data/local/tmp/dq1; O=${O:-$D/dl.txt}
W=$(grep '^wan=' $M/status | cut -d= -f2)
CA=/apex/com.android.conscrypt/cacerts
G=3986; VG=$M/bin/vtgid-arm64
N=${N:-3}; DL=${DL:-"0 5 12 20"}
TG=${TG:-"rutracker.org www.facebook.com discord.com www.wikipedia.org www.cloudflare.com ya.ru"}
MK="-o $W -m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000"
clean() {
    iptables -w 2 -t mangle -D VPN_ZAPRET -m connmark --mark 0x08000000/0x08000000 -j RETURN 2>/dev/null
    iptables -w 2 -t mangle -D OUTPUT $MK 2>/dev/null
    iptables -w 2 -t nat -D OUTPUT -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN 2>/dev/null
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
: > $O
iptables -w 2 -t nat -I OUTPUT 1 -m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN
iptables -w 2 -t mangle -I OUTPUT 1 $MK
iptables -w 2 -t mangle -I VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN
ipof() {
    case "$1" in *facebook.com) echo 157.240.205.35; return ;; esac
    $VG $G -c "curl -s -m 6 --capath $CA -H accept:application/dns-json 'https://1.1.1.1/dns-query?name=$1&type=A'" | grep -oE '"data":"[0-9.]+"' | head -1 | grep -oE '[0-9.]+'
}
for h in $TG; do echo "$h $(ipof $h)"; done | grep -v " $" > $D/dl.ips
echo "wan=$W delays=$DL" >> $O; cat $D/dl.ips >> $O
k=1
while [ $k -le $N ]; do
    pids=""
    while read -r h ip; do
        for d in $DL; do
            f=$D/dl.r.$h.$d
            $VG $G -c "(sleep $d; cat $D/ch_$h.bin) | timeout $((d + 14)) nc -w 5 -q 6 $ip 443 > $f.out 2> $f.err" &
            pids="$pids $!"
        done
    done < $D/dl.ips
    wait $pids
    while read -r h ip; do
        for d in $DL; do
            f=$D/dl.r.$h.$d
            sz=$(wc -c < $f.out); b=$(od -An -tx1 -N1 $f.out | tr -d ' ')
            echo "$(date +%T) $k $h $ip пауза $d: байт $sz первый ${b:--} ош: $(head -c 80 $f.err | tr '\n' ' ')" >> $O
        done
    done < $D/dl.ips
    k=$((k + 1))
    sleep 3
done
echo "готово $(date +%T)" >> $O
