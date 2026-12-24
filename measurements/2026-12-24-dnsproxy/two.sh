# busybox sh two.sh СЕКУНД — первый адрес DNS мёртв (7.0.0.1 — без ответа на SYN, 7.0.0.2 — принял TCP и молчит), второй 8.8.8.8 жив
# номер мёртвого меньше 8.8.8.8: dnsproxy сортирует адреса имени по возрастанию (порядок в ответе DNS не важен)
# 5471/5472 — имя dns.google с двумя адресами + запасной, как в модуле; 5475/5476 — те же два адреса двумя серверами -u, --upstream-mode=parallel
S=$1; cd /data/local/tmp/vtpair || exit 1; rm -f stop; B=/data/adb/ksu/bin/busybox; VG=$(ls /data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm* | head -n 1); CD=SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts
R="-p tcp -d 7.0.0.2 --dport 443 -j DNAT --to-destination 127.0.0.1:9443"; F="-d 7.0.0.1 -j DROP"
trap 'pkill -f "p 547[1-6] "; pkill -f "p 9443"; iptables -t nat -D OUTPUT $R; iptables -D OUTPUT $F' EXIT; trap 'exit 1' INT TERM HUP
iptables -t nat -I OUTPUT $R; iptables -I OUTPUT $F; $B nc -lk -p 9443 -e sleep 100 &
d() { $VG 3999 -c "$CD exec ./new -l 127.0.0.1 -p $1 --timeout=3s $2" > log.$1 2>&1 & }
for k in 1 2; do printf '8.8.8.8 dns.google\n7.0.0.%s dns.google\n' $k > h$k; d 547$((k+2)) "-u 77.88.8.8 --hosts-file-enabled --hosts-files=/data/local/tmp/vtpair/h$k"; done; sleep 1
for k in 1 2; do d 547$k "-v -u https://dns.google/dns-query -f https://8.8.8.8/dns-query -b 127.0.0.1:547$((k+2))"; d 547$((k+4)) "--upstream-mode=parallel -u https://7.0.0.$k/dns-query -u https://8.8.8.8/dns-query"; done
i=0; while [ $i -lt $S ] && [ ! -f stop ]; do sleep 1; i=$((i+1)); done
