#!/system/bin/sh
# Клиент раздачи: один и тот же кусок файла четырьмя способами сразу (порядок запуска — по кругу), способ узнаёт router.sh по порту.
#   tcp — как раздаёт модуль, race — гонка TCP, quic — QUIC как раздаёт модуль, qrace — гонка QUIC
# client.sh КРУГОВ БАЙТ; tr.links: «имя адрес путь»; строки в tr.out: круг способ адрес код байт tls_с первый_байт_с всего_с
cd /data/local/tmp; M=/data/adb/modules/vpn-to-hotspot-usb; I="iptables -w 5 -t mangle"; VARS=${VARS:-"tcp race quic qrace"}; b=$(($2-1)); c=0
# свой обход клиента — мимо: иначе пакеты правились бы дважды
clean() { trap '' INT TERM HUP; for p in tcp udp; do $I -D VPN_ZAPRET -p $p --dport 443 --sport 20000:23999 -j RETURN 2>/dev/null; done; }
trap clean EXIT; trap 'exit 1' INT TERM; trap '' HUP
for p in tcp udp; do $I -I VPN_ZAPRET 1 -p $p --dport 443 --sport 20000:23999 -j RETURN || exit 1; done
one() { case $2 in tcp) o=--http1.1; p=20000 ;; race) o=--http1.1; p=21000 ;; quic) o=--http3-only; p=22000 ;; qrace) o=--http3-only; p=23000 ;; esac
 p=$((p + c % 990)); r=$($M/bin/curl -sk $o -m ${TMO:-15} --connect-timeout 8 --local-port $p-$((p+9)) --resolve $3.googlevideo.com:443:$4 -H "Host: $3.gvt1.com" -r 0-$b -o /dev/null -w '%{http_code} %{size_download} %{time_appconnect} %{time_starttransfer} %{time_total}' "https://$3.googlevideo.com/$5")
 echo "$1 $2 $4 $r" >> tr.out; }
k=0; while [ $k -lt $1 ]; do k=$((k+1)); while read -r h a u; do c=$((c+10)); for v in $VARS; do one $k $v $h $a "$u" & done; wait; set -- "$1" "$2"; VARS="${VARS#* } ${VARS%% *}"; done < tr.links; done
