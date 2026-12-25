M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/tgs; W=$(sed -n 's/^wan=//p' $M/status); BB=/data/adb/ksu/bin/busybox
$M/bin/vtgid-arm64 3994 -c "curl -s -o /dev/null -m 3 --interface $W --local-port 47600 -w '%{http_code} %{errormsg}\n' http://77.88.8.8:443/"
TG="149.154.175.50 149.154.167.51 149.154.175.100 149.154.167.91 91.108.56.130 149.154.167.220"; C="77.88.8.8 1.1.1.1 140.82.121.4 185.15.59.224 57.144.74.192 151.101.1.140"
F="net 149.154.160.0/20 or net 91.108.56.0/22"; for a in $C; do F="$F or host $a"; done
echo "НАЧАЛО $(date +%T)"; timeout 20 tcpdump -ni $W -s 80 "$F" > $T 2>/dev/null &
sleep 1; for a in $TG $C; do for p in 80 443 5222; do $M/bin/vtgid-arm64 3994 -c "curl -s -o /dev/null -m 7 --interface $W http://$a:$p/" & done; ping -c 3 -W 2 -I $W $a >/dev/null 2>&1 & done; sleep 9; sleep 1
pkill -f "tcpdump -ni $W -s 80 net 149"; sleep 1
for a in $TG $C; do for p in 80 443 5222; do awk -v a="$a" -v p="$p" 'index($0,"> " a "." p ":") && /Flags \[S\]/ { s++ } index($0,"IP " a "." p " ") { if (/Flags \[S\.\]/) sa++; else if (/Flags \[R/) r++ } index($0,"IP " a " >") && /echo reply/ { e++ } END { printf "%s", (p==80 ? a " пинг " e+0 "/3" : "") " | :" p " SYN " s+0 " SYN-ACK " sa+0 " RST " r+0 (p==5222 ? "\n" : "") }' $T; done; done; rm -f $T
