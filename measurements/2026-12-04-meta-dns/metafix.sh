iptables="/system/bin/iptables -w"; ip6tables="/system/bin/ip6tables -w"
CHAIN_META_DNS=VPN_META_DNS; DNS_META_FIX=0; DNS_META_FIX_SAID=0
DNS_DEGRADED=1; DNS_STATE="dnsproxy doh"; DNS_STATE_MODE=direct; PHONE_DNS_ON=1
DNS_BOOTSTRAP="77.88.8.8:53 1.1.1.1:53 8.8.8.8:53"
log() { echo "LOG: $*"; }
eval "$(grep '^META_DOMAINS=' /data/local/tmp/vttd/lib/dns.sh)"
eval "$(sed -n '/^dns_meta_fix_need()/,/^dns_meta_fix_sync()/p' /data/local/tmp/vttd/lib/dns.sh | sed '$d' | sed 's/-A OUTPUT -p udp/-I OUTPUT 1 -p udp/')"
BB=/data/adb/ksu/bin/busybox
q() { su -g 3994 -c "$BB timeout 5 $BB nslookup $1 10.104.241.74" 2>&1 | sed -n '/^Name:/,$p' | grep -oE 'Address [0-9]+: [0-9.]+( |$)' | awk '{print $3}' | head -1; }
echo "до:    instagram=$(q instagram.com) www.facebook=$(q www.facebook.com) ya.ru=$(q ya.ru)"
dns_meta_fix_on
echo "правил v4: $($iptables -t nat -S $CHAIN_META_DNS | grep -c DNAT), v6: $($ip6tables -S $CHAIN_META_DNS | grep -c REJECT)"
$iptables -t nat -S $CHAIN_META_DNS | sed -n 2p
echo "после: instagram=$(q instagram.com) www.facebook=$(q www.facebook.com) web.whatsapp=$(q web.whatsapp.com) ya.ru=$(q ya.ru)"
echo "счётчики: $($iptables -t nat -L $CHAIN_META_DNS -v -n | awk 'NR>2 && $1>0 {print $1}' | tr '\n' ' ')"
dns_meta_fix_off
echo "снято: $($iptables -t nat -S OUTPUT | grep -c META) $($ip6tables -S OUTPUT | grep -c META)"
echo "снова: instagram=$(q instagram.com)"
