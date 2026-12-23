#!/system/bin/sh
# ttlset.sh 9|18 — проба: TTL подделки QUIC в текущей стратегии v6/v6_mix, перезапуск nfqws2 и ожидание новых аргументов
D=/data/adb/modules/vpn-to-hotspot-usb/zapret2/strategies; case "$1" in 9) n='ip_autottl=-2,9-20' ;; 18) n='ip_ttl=18' ;; *) exit 2 ;; esac
for f in v6 v6_mix; do sed -i "s/quic_google:ip_[a-z]*=[-0-9,]*:ip6_autottl/quic_google:$n:ip6_autottl/" $D/vt_soft_crck_$f.conf; done
i=0; while [ $i -lt 60 ]; do P=$(ps -A -o PID,ARGS | grep '[q]num=200 ' | awk '{print $1}'); [ -n "$P" ] && tr '\0' '\n' < /proc/$P/cmdline | grep -q "quic_google:$n:" && { echo "TTL $1 с $(date +%T), ждал $i с"; exit 0; }; sleep 1; i=$((i+1)); done; echo "НЕ применилось"; exit 1
