#!/system/bin/sh
# 23.12: видит ли ТСПУ имя, если перед ним в ClientHello 16 и больше расширений (у ssl.so Geedge до 28.12.2023 — нет).
# Готовые ClientHello через nc, мимо обхода модуля и AdGuard; gid 3999. Правила снимаются на выходе.
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/sp1; G=3999; N=${N:-6}
VG=$M/bin/vtgid-arm64; W=$(ip route get 77.88.8.8 | grep -oE 'dev [^ ]+' | head -1 | cut -d' ' -f2)
R1="-m owner --uid-owner 0 --gid-owner $G -p tcp -j RETURN"
MK="-m owner --uid-owner 0 --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000"
RZ="-m connmark --mark 0x08000000/0x08000000 -j RETURN"
clean() { iptables -w 2 -t nat -D OUTPUT $R1; iptables -w 2 -t mangle -D OUTPUT $MK; iptables -w 2 -t mangle -D VPN_ZAPRET $RZ; } 2>/dev/null
trap clean EXIT; trap 'exit 1' INT TERM HUP
iptables -w 2 -t nat -I OUTPUT 1 $R1; iptables -w 2 -t mangle -I OUTPUT 1 $MK; iptables -w 2 -t mangle -I VPN_ZAPRET 1 $RZ
echo "wan=$W oper=$(getprop gsm.operator.alpha) $(date +%H:%M:%S)"
V="p0 p10 p15 p16 p20 p40 a40 ok"; RV="ok a40 p40 p20 p16 p15 p10 p0"
run() {  # сайт адрес
    r=1; while [ $r -le $N ]; do
        [ $((r % 2)) = 1 ] && L=$V || L=$RV
        for v in $L; do
            h=$($VG $G -c "(cat $D/$1_$v.bin; sleep 2) | timeout 4 nc -w 3 $2 443 2>/dev/null | head -c 12 | xxd -p")
            case "$h" in 1603*) a=TLS ;; 1503*) a=ALERT ;; 485454*) a=ZAGL ;; "") a=MOLCH ;; *) a=$h ;; esac
            echo "$1 $v $a"
        done; r=$((r + 1)); done
}
run facebook 157.240.205.35 > $D/f.txt & run discord 162.159.137.232 > $D/d.txt & wait
cat $D/f.txt $D/d.txt
echo "$(date +%H:%M:%S)"
