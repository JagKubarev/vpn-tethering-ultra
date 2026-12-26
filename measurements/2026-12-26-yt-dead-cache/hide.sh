# dn.sh АДРЕС "САЙТ САЙТ" СЕК ЛИСТАНИЙ — именам rr1–rr16---САЙТ отдавать АДРЕС на время прогона; снимается само
M=/data/adb/modules/vpn-to-hotspot-usb; H=/data/local/tmp/dnh; I="iptables -w 3"; mkdir -p $H; echo 127.0.0.1:5354 > $H/hosts
n0=$(ls /data/local/tmp/dnh.lock 2>/dev/null); [ -z "$n0" ] || { echo "уже идёт"; exit 1; }; : > /data/local/tmp/dnh.lock
for z in $2; do n=1; while [ $n -le 16 ]; do echo "[/rr$n---$z.googlevideo.com/]tcp://127.0.0.1:5399" >> $H/hosts; n=$((n+1)); done; done
$M/bin/dnsproxy-arm64 -l 127.0.0.1 -p 5356 -u $H/hosts -v -o $H/log >/dev/null 2>&1 & DP=$!
rdr() { for p in udp tcp; do $I -t nat $1 -p $p --dport 53 -j REDIRECT --to-ports 5356; done; }
trap 'rdr "-D VPN_PHONE_DNS" 2>/dev/null; kill $DP 2>/dev/null; rm -rf /data/local/tmp/dnh /data/local/tmp/dnh.lock' EXIT; trap 'exit 1' INT TERM HUP
sleep 1; kill -0 $DP || { echo "dnsproxy стенда не встал"; exit 1; }
am force-stop com.google.android.youtube; rdr "-I VPN_PHONE_DNS 1"
sh /data/local/tmp/live.sh x https://www.youtube.com/shorts $3 $4
grep -oE 'rr[0-9]+---[a-z0-9-]+\.googlevideo\.com' $H/log | sort | uniq -c | sort -rn | head -20 > /data/local/tmp/lv/names
