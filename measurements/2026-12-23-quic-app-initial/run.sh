# sh run.sh ПАУЗА "АДРЕСА" — мимо очереди модуля и AdGuard (группа 3981), снимает правила сам
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/vtqa; I="/system/bin/iptables -w 2"; G=3981; T=/data/data/com.termux/files
W=$(sed -n 's/^wan=//p' $M/status)
rules() { n=1; [ $1 = -D ] && n=""; $I $1 OUTPUT $n -p udp --dport 443 -m owner --gid-owner $G -j ACCEPT; $I -t nat $1 OUTPUT $n -m owner --gid-owner $G -j RETURN; $I -t mangle $1 VPN_ZAPRET $n -m owner --gid-owner $G -j RETURN; $I -t mangle $1 OUTPUT $n -p udp -m owner --gid-owner $G -j CONNMARK --set-xmark 0x08000000/0x08000000; }
trap 'trap "" INT TERM HUP; rules -D' EXIT; trap 'exit 1' INT TERM HUP; rules -I
echo "# $(date '+%d.%m %T') $W"; $M/bin/vtgid-arm64 $G -c "LD_LIBRARY_PATH=$T/usr/lib exec $T/usr/bin/python3 $D/send.py $W $D/p.bin $M/zapret2/blobs/quic_initial_www_google_com.bin $1 $2"
