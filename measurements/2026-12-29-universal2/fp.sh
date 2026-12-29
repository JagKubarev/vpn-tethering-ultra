# fp.sh — отвечает ли MASQUE на портах, куда пускает Firefox VPN (80 3478 50000 51820); 443, 8443, 1701 — контроль
M=/data/adb/modules/vpn-to-hotspot-usb
q() { x=$($M/bin/vtgid-arm64 3998 -c "$M/bin/curl -sSk --http3-only -m 4 -o /dev/null --resolve apteka.ru:$1:$2 https://apteka.ru:$1/ 2>&1" </dev/null); case "$x" in *DRAIN*) r=жив;; *) r=молчит;; esac; echo "$2 $1 $r"; }
for ip in 162.159.198.1 162.159.198.2 162.159.199.2; do for p in 443 8443 1701 80 3478 50000 51820; do q $p $ip & done; wait; done | sort
