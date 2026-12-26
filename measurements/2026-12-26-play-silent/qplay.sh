#!/system/bin/sh
# Живые установки Play в трёх режимах QUIC к стойкам: сейчас (модуль отбивает), открыт (пропуск uid Play), гонка (uid Play в VPN_YT_QRACE). Счётчики — принято со стоек Google по UDP и TCP.
# qplay.sh МАКС_СЕК режим:пакет... Правила временные, снимаются сами
cd /data/local/tmp; I="iptables -w 5"; mx=$1; shift; U=$(pm list packages -U com.android.vending | sed 's/.*uid://' | cut -d, -f1 | head -1); W=$(sed -n 's/^wan=//p' /data/adb/modules/vpn-to-hotspot-usb/status); L=vpn_tether.log; C=QP_CNT
O="OUTPUT -p udp --dport 443 -m owner --uid-owner $U -j ACCEPT"; G="-o $W -p udp --dport 443 -m owner --uid-owner $U -j VPN_YT_QRACE"
off() { $I -D $O; $I -t nat -D OUTPUT $G; } 2>/dev/null
fin() { trap '' EXIT; off; $I -t mangle -D INPUT -i $W -j $C; $I -t mangle -F $C; $I -t mangle -X $C; } 2>/dev/null
trap fin EXIT; trap 'exit 1' INT TERM HUP
$I -t mangle -N $C; for p in udp tcp; do $I -t mangle -A $C -p $p --sport 443 -m iprange --src-range 74.125.0.0-74.125.255.255 -j RETURN; $I -t mangle -A $C -p $p --sport 443 -s 173.194.0.0/16 -j RETURN; $I -t mangle -A $C -p $p --sport 443 -s 172.217.152.0/21 -j RETURN; $I -t mangle -A $C -p $p --sport 443 -s 188.170.166.0/24 -j RETURN; done; $I -t mangle -I INPUT 1 -i $W -j $C || exit 1
for x in "$@"; do while iptables -w 5 -t nat -S PSWAP >/dev/null 2>&1; do sleep 5; done; m=${x%%:*}; app=${x#*:}; pm path $app >/dev/null 2>&1 && { echo "$app уже стоит — не трогаю"; continue; }
 off; case $m in открыт) $I -I $O;; гонка) n=$($I -t nat -S OUTPUT | grep '^-A ' | grep -n ' -j ADGUARD_OUTPUT$' | head -1 | cut -d: -f1); $I -t nat -I OUTPUT ${n:-1} $G || echo "ERR правило гонки";; esac
 n0=$(grep -c "Play:" $L); $I -t mangle -Z $C; r0=$(grep -c . vpn_tether_ytqrace.log)
 o=$(sh pl.sh $mx $app); d=$(grep "Play:" $L | tail -n +$((n0+1)))
 echo "[$m] $o | обрывов $(echo "$d" | grep -c "рву") | $($I -t mangle -nvxL $C | awk '/188.170/{k+=$2} /udp|^ *[0-9]+ +[0-9]+ RETURN +17/{u+=$2} /tcp|^ *[0-9]+ +[0-9]+ RETURN +6 /{t+=$2} END{printf "принято QUIC %.1f МБ, TCP %.1f МБ, из них кэш YOTA %.1f", u/1e6, t/1e6, k/1e6}') | тихих секунд $(awk '$2<20{z++} END{print z+0}' plb/$app.t) | исходящих пакетов QUIC мимо отказа: $($I -nvxL OUTPUT | awk -v u=$U '/ACCEPT/&&/udp/&&$0~u{print $1; exit}') | гонок $(tail -n +$((r0+1)) vpn_tether_ytqrace.log | grep -c ' портов ')"
 grep -qx $app plb/mine 2>/dev/null && pm uninstall $app >/dev/null 2>&1; input keyevent HOME; sleep 2; done; echo КОНЕЦ
