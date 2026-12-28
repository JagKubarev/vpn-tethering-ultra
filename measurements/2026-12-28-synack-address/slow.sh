# slow.sh МИНУТ — копится ли штраф Google по времени: запрос к YouTube раз в ~3 с, подделка с именем www.google.com (как v6_gfake 10.12)
# очередь 314, порты 45000-45999; сторож раз в 20 с: www.google.com открыто на 3 адреса; в штраф — приёмы (lw) и сам модуль (mp.sh)
cd /data/local/tmp/un; U=$PWD; M=/data/adb/modules/vpn-to-hotspot-usb; Z=$M/zapret2; V=$M/bin/vtgid-arm64; L=slow.log; : > $L; : > slow.ld; : > slow.mon; rm -f pen.*; say() { echo "$(date +%T) $*" >> $L; }
as() { $V 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=as'" </dev/null; }
k=0; while :; do e=$(as); case "$e" in *AS31205*) break;; esac; k=$((k+1)); [ $k -gt 10 ] && { say "мягкий выход не выпал"; exit 1; }; sh $M/webctl.sh net-renew >/dev/null 2>&1; sleep 25; done
W=$(sed -n 's/^wan=//p' $M/status); I="iptables -w 5"; NP=""
rul() { $I -t mangle $1 POSTROUTING -o $W -p tcp --sport 45000:45999 --dport 443 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 314 --queue-bypass
 $I -t mangle $1 VPN_ZAPRET -p tcp --sport 45000:45999 -j RETURN; $I -t mangle $1 OUTPUT -p tcp --sport 45000:45999 -m owner --gid-owner 3999 -j CONNMARK --set-xmark 0x08000000/0x08000000
 $I -t mangle $1 OUTPUT -p tcp --dport 443 -m owner --gid-owner 3998 -j CONNMARK --set-xmark 0x08000000/0x08000000; $I -t nat $1 OUTPUT -p tcp -m owner --gid-owner 3998 -j RETURN; }
trap 'rul -D; kill $NP; say КОНЕЦ' EXIT; trap 'exit 1' INT TERM HUP; rul -I
$M/bin/nfqws2-arm64 --qnum=314 --uid=0:3998 --bind-fix4 --lua-init=@$Z/lua/zapret-lib.lua --lua-init=@$Z/lua/zapret-antidpi.lua --blob=gg:@$Z/blobs/tls_clienthello_www_google_com.bin --filter-tcp=443 --payload=tls_client_hello --lua-desync=fake:blob=gg:tcp_ts=-10000:repeats=2 --lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1 > slow.nq 2>&1 & NP=$!; sleep 1; kill -0 $NP || { say "nfqws2 упал"; exit 1; }
A1="172.217.112.4 172.217.113.4 172.217.114.4 172.217.115.4 172.217.116.4 172.217.117.4 172.217.118.4 172.217.119.4"; A2="142.251.150.119 142.251.151.119 142.251.153.119 142.251.154.119 142.251.155.119"
n=0; bad=0; end=$(( $(date +%s) + $1*60 )); tm=0; pn=0; wv=0; say "старт: $e"
while [ $(date +%s) -lt $end ]; do n=$((n+1)); case $((n%4)) in 0) h=www.youtube.com; s=$A2;; 1) h=i.ytimg.com; s=$A2;; *) h=youtubei.googleapis.com; s=$A1;; esac
 set -- $s; i=$((RANDOM%$#)); shift $i; ( x=$($V 3999 -c "curl -s -k -o /dev/null -m 5 --local-port $((45000+n%240*4))-$((45003+n%240*4)) --resolve $h:443:$1 -w '%{http_code} %{time_appconnect}' https://$h/" </dev/null); echo "$(date +%T) $h $1 $x" >> slow.ld ) &
 now=$(date +%s); if [ $((now-tm)) -ge 20 ]; then tm=$now; w=""; : > mm; for a in 142.251.151.119 142.251.156.119 172.217.112.4; do ( echo $($V 3998 -c "curl -s -k -o /dev/null -m 4 --resolve www.google.com:443:$a -w '%{http_code}' https://www.google.com/generate_204" </dev/null) >> mm ) & w="$w $!"; done; wait $w; g=$(grep -c 000 mm); f=$(tail -10 slow.ld | grep -c ' 000 '); echo "$(date +%T) google_молчат $g/3 нагрузка_срывов $f/10" >> slow.mon
  if [ $g = 3 ] || [ $f -ge 7 ]; then bad=$((bad+1)); else [ $wv = 1 ] && say "отпустило"; bad=0; wv=0; fi
  if [ $bad -ge 2 ]; then [ $wv = 0 ] && say "ШТРАФ: google молчат $g/3, срывов $f/10, запросов $n"; wv=1; if [ $pn -lt 4 ]; then pn=$((pn+1)); { echo "nm youtubei.googleapis.com 172.217.112.4"; echo "nm youtubei.googleapis.com 172.217.116.4"; echo "nm www.youtube.com 142.251.151.119"; echo "nm www.google.com 142.251.153.119"; echo "nm discord.com cf"; } > tg; sh un4.sh lw $U/pen.$pn 2; sh mp.sh > pen.m$pn; fi; fi; fi
 sleep 3; done
