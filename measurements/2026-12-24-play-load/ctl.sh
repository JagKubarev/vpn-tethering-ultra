#!/system/bin/sh
# Контроль к cap.sh: файл Google с кэша, посторонние сайты, видео с кэша, две и три стойки разом. sh ctl.sh СЕК
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/plb; W=$(grep '^wan=' $M/status | cut -d= -f2); I="iptables -w 2"; VG=$M/bin/vtgid-arm64; C=/data/local/tmp/vt_capcurl; S=$1
cp $M/bin/curl $C; chmod 755 $C
trap 'exec 2>/dev/null; $I -t nat -D OUTPUT -m owner --gid-owner 3972 -j RETURN; $I -t mangle -D OUTPUT -o $W -p tcp -m owner --gid-owner 3972 -j CONNMARK --set-xmark 0x08000000/0x08000000; rm -f $C /data/local/tmp/vt_kn*' EXIT; trap 'exit 1' INT TERM HUP
$I -t nat -I OUTPUT 1 -m owner --gid-owner 3972 -j RETURN; $I -t mangle -I OUTPUT 1 -o $W -p tcp -m owner --gid-owner 3972 -j CONNMARK --set-xmark 0x08000000/0x08000000
g() { printf 'url = "%s"\noutput = "/dev/null"\n' "$2" > /data/local/tmp/vt_kn.$3; chmod 644 /data/local/tmp/vt_kn.$3
 echo "$(date +%T) $1 $($VG 3972 -c "$C -s -k -L --http1.1 --interface $W -m $S -K /data/local/tmp/vt_kn.$3 -w '%{http_code} %{remote_ip} %{size_download} Б tls %{time_appconnect} %{speed_download} Б/с'")"; }
v() { set -- $1 $(sed -n "$1p" $D/r.$2); printf '%s&range=0-39999999' "$(grep "^$2 " $D/urls | cut -d' ' -f2-)"; }
g "файл Google" "$(cat $D/link)" 1
g "Яндекс-зеркало" https://mirror.yandex.ru/ubuntu-releases/24.04/ubuntu-24.04.4-desktop-amd64.iso 1
g "Hetzner/OVH" https://proof.ovh.net/files/100Mb.dat 1
g "видео кэш" "$(v 1 k)" 1; g "видео кэш 2" "$(v 2 k)" 1
g "2 стойки а" "$(v 3 s)" 3 & sleep 0.5; g "2 стойки б" "$(v 4 s)" 4; wait
