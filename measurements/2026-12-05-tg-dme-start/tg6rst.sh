# Проба 05.12: RST на IPv6 к сетям Telegram для uid 10348 на всех TCP-портах, кроме 443 и 80 (ДЦ отвечают только
# на них; на 5222/9941/5448/7909 приложение ждало тайм-аута ~1,5–2 мин). Ставит правила, запускает tgstart.sh
# (перезапуск Telegram + снимки), снимает правила при любом выходе.
U=10348; M=/data/adb/modules/vpn-to-hotspot-usb; DIR=/data/local/tmp/vtsim
NETS=$(tr -d '\r' < $M/warp/telegram.txt | grep -E '^[0-9a-f]+:')
ip -6 rule | grep -q "uidrange $U-$U lookup" || { echo "режим Telegram по IPv6 не включён — выхожу"; exit 1; }
grep -E "Сеть:|площадка" /data/local/tmp/vpn_tether.log | tail -2
del() { for n in $NETS; do ip6tables -D VPN_WARP_V6 -m owner --uid-owner $U -d $n -p tcp -m multiport ! --dports 80,443 -j REJECT --reject-with tcp-reset 2>/dev/null; done; echo "правила сняты"; }
trap 'del; exit' INT TERM HUP
for n in $NETS; do ip6tables -I VPN_WARP_V6 1 -m owner --uid-owner $U -d $n -p tcp -m multiport ! --dports 80,443 -j REJECT --reject-with tcp-reset || { del; exit 1; }; done
ip6tables -nvL VPN_WARP_V6 | sed -n '3,4p'
sh $DIR/tgstart.sh rst ${1:-25}
del
