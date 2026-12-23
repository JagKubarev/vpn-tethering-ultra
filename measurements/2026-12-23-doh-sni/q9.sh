#!/system/bin/sh
# dnsproxy с мёртвым основным и одним запасным; каждый запрос — свежий процесс (новое соединение). Группа 3999 — как у модуля.
M=/data/adb/modules/vpn-to-hotspot-usb; V=/data/local/tmp/q9; mkdir -p $V; N=${1:-8}
export SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts
trap 'busybox pkill -f "dnsproxy-arm64 -l 127.0.0.1 -p 54[0-9][0-9]"; rm -rf $V' EXIT
one() { # метка порт запасной
 $M/bin/vtgid-arm64 3999 -c "exec $M/bin/dnsproxy-arm64 -l 127.0.0.1 -p $2 --timeout=3s -u https://127.0.0.1:9/dns-query -f $3 -b 77.88.8.8:53 -o $V/l$2" >/dev/null 2>&1 & p=$!
 sleep 1; t=$(date +%s%3N)
 a=$(printf '\022\064\001\000\000\001\000\000\000\000\000\000\007example\003com\000\000\001\000\001' | busybox timeout 5 busybox nc -u -w 5 127.0.0.1 $2 | od -An -tx1 | tr -d ' \n' | cut -c8,13-16)
 e=$(sed -n 's/.*err="*//p' $V/l$2 | tail -1 | tail -c 90)
 kill $p 2>/dev/null; echo "$1 ${a:-нет} $e" >> $V/r
}
k=0; while [ $k -lt $N ]; do
 one 9.9.9.9 $((5400 + k)) https://9.9.9.9/dns-query &
 one 149.112.112.112 $((5420 + k)) https://149.112.112.112/dns-query &
 one dns.quad9.net $((5440 + k)) https://dns.quad9.net/dns-query &
 one 1.1.1.1 $((5460 + k)) https://1.1.1.1/dns-query &
 one 8.8.8.8 $((5480 + k)) https://8.8.8.8/dns-query &
 wait; k=$((k + 1)); done
echo "=== $(date '+%d.%m %T') $(sed -n 's/^net_label=//p' $M/status), код+число ответов (00002 = ок)"
awk '{n[$1]++; if($2 ~ /^0000[1-9]/)o[$1]++} END{for(i in n)printf "%-18s %d/%d\n",i,o[i],n[i]}' $V/r | sort; grep -vE ' 0000[1-9]' $V/r | sort | uniq -c | head -6
