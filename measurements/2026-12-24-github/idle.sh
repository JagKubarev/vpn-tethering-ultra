#!/system/bin/sh
# 1) Простой: запрос, пауза, второй запрос тем же соединением (curl --rate, new=0 — соединение прежнее); 2) сторож: новые соединения каждые 4 с,
# в журнал — медленное (DNS > 0,5 с, TLS > 1,2 с) и отказы. Пути: 3984 — мимо AdGuard через обход, 3985 — без обхода, 2000 — через AdGuard. ~6 мин
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/ghi; rm -rf $T; mkdir $T; chmod 777 $T; B=$T/curl; cp $M/bin/curl $B; chmod 755 $B; trap 'rm -f $B' EXIT
sv() { [ $1 = 2000 ] && su 2000 -c "$2" || $M/bin/vtgid-arm64 $1 -c "$2"; }
W="-w '%{num_connects} %{time_starttransfer} %{time_total} %{http_code} rc=%{exitcode}\n'"
idle() { u=$4; o=$(sv $1 "$B -sk -o /dev/null -o /dev/null -m 15 --rate $3 $W $u $u" 2>&1 | tail -1); echo "$2с $1 $(echo $u | cut -d/ -f3) $(date +%T) new=$o" >> $T/idle; }
for g in 3984 3985 2000; do for u in https://github.com/robots.txt https://github.githubassets.com/favicons/favicon.svg https://avatars.githubusercontent.com/u/9919?s=40; do for r in 12:300/h 30:120/h 60:60/h 100:36/h; do ( n=$((330/${r%%:*})); [ $n -gt 4 ] && n=4; while [ $n -gt 0 ]; do idle $g ${r%%:*} ${r#*:} "$u"; n=$((n-1)); done ) & P="$P $!"; sleep 0.3; done; done; done
S=$(date +%s); while [ $(($(date +%s)-S)) -lt 340 ]; do for g in 3984 2000; do for h in github.com github.githubassets.com api.github.com signal.org ya.ru; do ( o=$(sv $g "$B -sk -o /dev/null -m 10 -w '%{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{http_code} %{remote_ip}' https://$h/robots.txt" 2>&1); echo "$(date +%T) $g $h $o" >> $T/new ) & done; done; sleep 4; done; wait
echo "=== простой: второй запрос (new=0 — тем же соединением)"; awk '{split($5,a,"=");k=$1" "$2" "$3;n[k]++;if(a[2]=="0")z[k]++;if($6>1.2||$8=="000")b[k]++;if($6>m[k])m[k]=$6}END{for(k in n)printf "%-48s тем же %d/%d, плохо %d, худший %.2f с\n",k,z[k],n[k],b[k],m[k]}' $T/idle | sort -k2,3 -k1n
echo "=== новые соединения"; awk '{k=$2" "$3;n[k]++;bad=($4>0.5||$6>1.2||$6==0);if(bad){b[k]++;L[++c]=$0}s[k]+=$6}END{for(k in n)printf "%-34s %d, плохих %d, TLS средн. %.2f\n",k,n[k],b[k],s[k]/n[k];print "--- плохие";for(i=1;i<=c&&i<=40;i++)print L[i]}' $T/new
