#!/system/bin/sh
# GitHub: TLS и ответ по именам — через обход (3984), без обхода (3985), через AdGuard (uid shell 2000). По 3 раза
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/ght; rm -rf $T; mkdir $T; chmod 777 $T; B=$T/curl; cp $M/bin/curl $B; chmod 755 $B; trap 'rm -rf $T' EXIT
W="-w '%{time_connect} %{time_appconnect} %{time_total} %{http_code}'"
date +%T; ip route get 8.8.8.8 | head -1 | sed 's/src.*//'; dumpsys activity activities 2>/dev/null | grep -m1 topResumedActivity | grep -oE 'com\.[A-Za-z.]+/' 
for k in 1 2 3; do V=; for h in github.com api.github.com github.githubassets.com avatars.githubusercontent.com raw.githubusercontent.com objects.githubusercontent.com camo.githubusercontent.com release-assets.githubusercontent.com alive.github.com collector.github.com; do (
 a=$(ping -c1 -W2 $h 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'); [ -n "$a" ] || { echo "$h нет-адреса" >> $T/x; exit; }
 c="$B -sk -o /dev/null -m 6 --resolve $h:443:$a $W https://$h/"
 echo "$h $a обход $($M/bin/vtgid-arm64 3984 -c "$c")" >> $T/$h; echo "$h $a без $($M/bin/vtgid-arm64 3985 -c "$c")" >> $T/$h; echo "$h $a adguard $(su 2000 -c "$c")" >> $T/$h ) & V="$V $!"; sleep 0.2; done; wait $V; done
cat $T/x $T/*.com 2>/dev/null | awk 'NF<4{print;next}{k=$1" "$3;h[$1]=1;if(ad[$1]!~$2)ad[$1]=ad[$1]" "$2;n[k]++;if($5>0){g[k]++;s[k]+=$5;t[k]+=$6}}END{for(x in h){printf "%-38s",x;split("обход без adguard",e," ");for(i=1;i<=3;i++){k=x" "e[i];printf " | %s %d/%d %.2f/%.2f",e[i],g[k],n[k],g[k]?s[k]/g[k]:0,g[k]?t[k]/g[k]:0}print " |"ad[x]}}' | sort
