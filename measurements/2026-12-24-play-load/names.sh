#!/system/bin/sh
# Куски — до 10 МБ: больше YouTube притормаживает сам (~400 КБ/с и с кэша). SK — сколько ссылок пропустить, T=нет — стойки не из списка (кэш)
# Скорость одной стойки под разными именами: одна ссылка на видео (links.sh), Host всегда свой, по кругу. sh names.sh СЕК СКОЛЬКО_ССЫЛОК КРУГОВ
#   gv  — настоящее имя googlevideo, путь модуля (малое окно, подделка-нули)   gvt — то же, но имя в ClientHello …gvt1.com (как у Play)
#   oth — имя в ClientHello постороннее (example.org)                            fk  — googlevideo, а в подделке ClientHello с нейтральным именем
#   race — через гонку TCP модуля
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/plb; W=$(grep '^wan=' $M/status | cut -d= -f2); I="iptables -w 2"; VG=$M/bin/vtgid-arm64; C=$D/curl; NP=""
SK=${SK:-0}; S=$1; LN=$2; K=$3; VARS=${VARS:-"gv gvt oth fk race"}; GR=3971-3973; cp $M/bin/curl $C; chmod 755 $C $D
QR="-o $W -p tcp --dport 443 -m mark ! --mark 0x40000000/0x40000000"   # все пакеты, как у модуля: с первыми 40 окно остаётся крошечным, скорость 30–70 КБ/с
clean() { trap '' INT TERM HUP; [ -n "$NP" ] && kill $NP; $I -t mangle -D POSTROUTING -m owner --gid-owner 3973 $QR -j NFQUEUE --queue-num 263 --queue-bypass
 $I -t mangle -D VPN_ZAPRET -m owner --gid-owner 3973 -j RETURN; $I -t nat -D OUTPUT -p tcp --dport 443 -m owner --gid-owner 3971 -j REDIRECT --to-ports 5358
 $I -t nat -D OUTPUT -m owner --gid-owner $GR -j RETURN; $I -t mangle -D OUTPUT -o $W -p tcp -m owner --gid-owner $GR -j CONNMARK --set-xmark 0x08000000/0x08000000; }
trap 'clean 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
$I -t nat -I OUTPUT 1 -m owner --gid-owner $GR -j RETURN; $I -t nat -I OUTPUT 1 -p tcp --dport 443 -m owner --gid-owner 3971 -j REDIRECT --to-ports 5358
$I -t mangle -I OUTPUT 1 -o $W -p tcp -m owner --gid-owner $GR -j CONNMARK --set-xmark 0x08000000/0x08000000
for p in $(pidof nfqws2-arm64); do tr '\0' '\n' < /proc/$p/cmdline | grep -qx -e '--qnum=200' && A=$(tr '\0' ' ' < /proc/$p/cmdline); done
A=$(echo "$A" | sed 's/--qnum=200/--qnum=263/; s/fake:blob=0x00000000:tcp_seq=-10000:repeats=2/fake:blob=tls_clienthello_sochi_park:tcp_seq=-10000:repeats=2/g')
set -f; $A > $D/nq 2>&1 & NP=$!; set +f; sleep 1.2; kill -0 $NP || { tail -n 3 $D/nq; exit 1; }
$I -t mangle -I VPN_ZAPRET 1 -m owner --gid-owner 3973 -j RETURN; $I -t mangle -I POSTROUTING 1 -m owner --gid-owner 3973 $QR -j NFQUEUE --queue-num 263 --queue-bypass
k=0; while [ $k -lt $K ]; do k=$((k+1)); grep " ${T:-список}\$" $D/racks | tail -n +$((SK+1)) | head -n $LN | while read -r id h a l; do
 u=$(grep "^$id " $D/urls | cut -d' ' -f2-); P=${u#https://$h}
 for v in $VARS; do g=3972; n=$h; if=--interface\ $W; case $v in gvt) n=${h%googlevideo.com}gvt1.com ;; oth) n=example.org ;; fk) g=3973 ;; race) g=3971; if="" ;; esac
  printf 'url = "https://%s%s&range=0-8999999"\nheader = "Host: %s"\noutput = "/dev/null"\n' "$n" "$P" "$h" > $D/kn; chmod 644 $D/kn
  echo "$k $(date +%T) $a $v $($VG $g -c "$C -s -k --http1.1 $if -m $S --resolve $n:443:$a -K $D/kn -w '%{http_code} %{size_download} Б tls %{time_appconnect} 1-й %{time_starttransfer} %{speed_download} Б/с'")"
 done; done; done; rm -f $D/kn
