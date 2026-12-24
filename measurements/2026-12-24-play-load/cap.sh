#!/system/bin/sh
# Потолок стоек: на соединение или общий, и есть ли он у QUIC. Одно соединение / 3 стойки разом / QUIC (гонка модуля, uid YouTube 10200) / кэш оператора. sh cap.sh СЕК
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/plb; W=$(grep '^wan=' $M/status | cut -d= -f2); I="iptables -w 2"; VG=$M/bin/vtgid-arm64; C=/data/local/tmp/vt_capcurl; S=$1
cp $M/bin/curl $C; chmod 755 $C
trap 'exec 2>/dev/null; $I -t nat -D OUTPUT -m owner --gid-owner 3972 -j RETURN; $I -t mangle -D OUTPUT -o $W -p tcp -m owner --gid-owner 3972 -j CONNMARK --set-xmark 0x08000000/0x08000000; rm -f $C /data/local/tmp/vt_kn*' EXIT; trap 'exit 1' INT TERM HUP
$I -t nat -I OUTPUT 1 -m owner --gid-owner 3972 -j RETURN; $I -t mangle -I OUTPUT 1 -o $W -p tcp -m owner --gid-owner 3972 -j CONNMARK --set-xmark 0x08000000/0x08000000
one() { # подпись строка_racks tcp|quic
 set -- "$1" $(sed -n "$2p" $D/r.$3) $4 $2; k=/data/local/tmp/vt_kn.$1.$7; u=$(grep "^$2 " $D/urls | cut -d' ' -f2-)
 printf 'url = "%s&range=0-39999999"\noutput = "/dev/null"\n' "$u" > $k; chmod 644 $k; f='%{http_code} %{size_download} Б tls %{time_appconnect} %{speed_download} Б/с'
 o="-s -k -m $S --resolve $3:443:$4 -K $k -w '$f'"
 if [ "$6" = quic ]; then r=$(su 10200 -c "$C --http3-only $o" 2>/dev/null); else r=$($VG 3972 -c "$C --http1.1 --interface $W $o"); fi; echo "$(date +%T) $1 $4 $r"; }
grep ' список$' $D/racks > $D/r.s; grep ' нет$' $D/racks > $D/r.k
one один 1 s tcp; for n in 1 2 4; do one втроём $n s tcp & done; wait; one quic 1 s quic; one quic 2 s quic; one кэш 1 k tcp; one quic 4 s quic; one один 2 s tcp
