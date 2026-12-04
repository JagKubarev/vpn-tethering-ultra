#!/system/bin/sh
# Имитация отката DNS: DoH dnsproxy (группа 3999) через WAN отбит; телефон резолвит Мету через netd (ping)
ST=/data/adb/modules/vpn-to-hotspot-usb/status
LOG=/data/local/tmp/vpn_tether.log
D=/data/local/tmp/vtsim; O=$D/meta-run.log; C=VTSIM
W=$(grep '^wan=' $ST | cut -d= -f2)
up() { for t in iptables ip6tables; do $t -w -N $C 2>/dev/null; $t -w -F $C
    $t -w -A $C -o "$W" -p tcp -m owner --uid-owner 0 --gid-owner 3999 -m mark ! --mark 0x20000000/0x20000000 -j REJECT --reject-with tcp-reset
    $t -w -A $C -o "$W" -p udp --dport 443 -m owner --uid-owner 0 --gid-owner 3999 -j REJECT
    $t -w -C OUTPUT -j $C 2>/dev/null || $t -w -I OUTPUT 1 -j $C; done; }
down() { for t in iptables ip6tables; do while $t -w -D OUTPUT -j $C 2>/dev/null; do :; done; $t -w -F $C 2>/dev/null; $t -w -X $C 2>/dev/null; done; }
r() { ping -c 1 -W 1 "$1" 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'; }
snap() { echo "$(date +%T) [$1] $(grep -E '^(dns_degraded|dns_state)=' $ST | tr '\n' ' ') цепочка=$(iptables -w -t nat -S OUTPUT | grep -c VPN_META_DNS) счёт=$(iptables -w -t nat -L VPN_META_DNS -v -n 2>/dev/null | awk 'NR>2 {s+=$1} END {print s+0}') ig=$(r instagram.com) fb=$(r www.facebook.com) wa=$(r web.whatsapp.com) ya=$(r ya.ru)" >> $O; }
trap 'down; echo "$(date +%T) правила сняты (trap)" >> $O' EXIT INT TERM HUP
: > $O; L0=$(wc -c < $LOG)

up; echo "$(date +%T) === DoH отбит ===" >> $O
sleep 120
down; echo "$(date +%T) === DoH открыт ===" >> $O
sleep 60
tail -c +$((L0 + 1)) $LOG | grep -a -E "DoH|Мет|DNS" > $D/meta-daemon.log
echo "$(date +%T) готово" >> $O
