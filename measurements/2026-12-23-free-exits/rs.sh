# Riseup: TCP к шлюзам (прошлая проверка через telnet:// у curl негодна — код 1), AdGuard VPN / прочие имена. sh rs.sh
M=/data/adb/modules/vpn-to-hotspot-usb; VG=$M/bin/vtgid-arm64; W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1); O=/data/local/tmp/vtalt/rs; : > $O; chmod 666 $O
for ip in 163.172.20.106 195.154.119.165 51.15.9.205 51.159.197.108; do for p in 80 1194 9443; do for i in $W warp0; do
 ( r=$($VG 3997 -c "curl -s -o /dev/null -m 5 --interface $i -w '%{time_connect} %{exitcode}' http://$ip:$p/" 2>/dev/null); echo "$ip $p $i $r" >> $O ) & done; done; done; wait; sort $O
for h in vpn.mozilla.org api.accounts.firefox.com muc139.m1.fastly-masque.net; do for k in 1 2 3; do $VG 3997 -c "curl -s -o /dev/null -m 8 --interface $W -w '$h %{http_code} %{time_appconnect} %{exitcode} %{ssl_verify_result}\n' https://$h$([ $h = muc139.m1.fastly-masque.net ] && echo :2499)/" 2>/dev/null; done; done
$VG 3997 -c "curl -s -m 8 --interface $W https://vpn.mozilla.org/api/v1/fpn/status -w ' status %{http_code}\n'" | cut -c1-300
