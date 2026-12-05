# Проба 05.12: IPv6 Telegram (uid 10348) к сетям Telegram на TCP-портах кроме 80/443 -> тот же адрес :443 (DNAT).
# account0 крутит [f002::a]:7909/5448 — ДЦ там молчит. Ставит правила, проверяет curl (uid 0, временное правило),
# перезапускает Telegram (tgstart.sh), снимает правила при любом выходе.
U=10348; M=/data/adb/modules/vpn-to-hotspot-usb; DIR=/data/local/tmp/vtsim
NETS=$(tr -d '\r' < $M/warp/telegram.txt | grep -E '^[0-9a-f]+:')
ip -6 rule | grep -q "uidrange $U-$U lookup" || { echo "режим Telegram по IPv6 не включён — выхожу"; exit 1; }
r() { ip6tables -t nat $1 -m owner --uid-owner $2 -d $3 -p tcp -m multiport ! --dports 80,443 -j DNAT --to-destination :443; }
del() { for n in $NETS; do r "-D OUTPUT" $U $n 2>/dev/null; done; r "-D OUTPUT" 0 2001:67c:4e8::/48 2>/dev/null; echo "правила сняты"; }
trap 'del; exit' INT TERM HUP
for n in $NETS; do r "-I OUTPUT 1" $U $n || { del; exit 1; }; done
r "-I OUTPUT 1" 0 2001:67c:4e8::/48 || { del; exit 1; }
echo "== curl [f002::a]:7909 через DNAT (uid 0):"; curl -s -o /dev/null -m 5 --interface warp0 -w "conn=%{time_connect} code=%{http_code}\n" "http://[2001:67c:4e8:f002::a]:7909/"
r "-D OUTPUT" 0 2001:67c:4e8::/48
ip6tables -t nat -nvL OUTPUT | sed -n '3,4p'
sh $DIR/tgstart.sh dnat ${1:-20}
ip6tables -t nat -nvxL OUTPUT | awk '/DNAT/ && /10348/{s+=$1} END{print "DNAT пакетов (SYN):", s+0}'
del
