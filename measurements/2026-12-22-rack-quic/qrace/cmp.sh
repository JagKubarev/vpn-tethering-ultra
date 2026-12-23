# Сравнение настроек гонки QUIC разом: у каждой свой vtqrace и группа curl (3980+i -> порт 5360+i). Нужен включённый vtq.sh
# (пропуск его группы 3989). sh cmp.sh КРУГОВ "1,100,1 4,1,4 ..."
D=/data/local/tmp/vtq; I="/system/bin/iptables -w 2"; VG=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; C=/data/adb/modules/vpn-to-hotspot-usb/bin/curl
W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p'); T=/data/local/tmp/vtq_cmp; mkdir -p $T; P=""; H=r4---sn-4g5edndz.googlevideo.com
R="${RACKS:-74.125.99.100 74.125.110.134 173.194.160.129 74.125.104.231 74.125.154.179 173.194.182.105}"; B=${B:-$D/vtqrace}
off() { trap '' INT TERM HUP; kill $P 2>/dev/null; i=0; for v in $V; do i=$((i+1)); $I -t nat -D OUTPUT -p udp --dport 443 -m owner --gid-owner $((3980+i)) -j REDIRECT --to-ports $((5360+i)) 2>/dev/null; done; }
V="$2"; trap off EXIT; trap 'exit 1' INT TERM HUP; : > $T/out
i=0; for v in $V; do i=$((i+1)); $VG 3989 -c "exec $B $W $((5360+i)) $(echo $v | tr , ' ')" > $T/r$i 2>&1 & P="$P $!"
 $I -t nat -I OUTPUT 1 -p udp --dport 443 -m owner --gid-owner $((3980+i)) -j REDIRECT --to-ports $((5360+i)); done; sleep 0.5
k=0; while [ $k -lt $1 ]; do k=$((k+1)); q=""; for a in $R; do i=0; for v in $V; do i=$((i+1))
 $VG $((3980+i)) -c "echo \"$v $a \$($C -k -s -m 3 --http3-only --resolve $H:443:$a -o /dev/null -w '%{http_code} %{time_total}' https://$H/generate_204)\"" >> $T/out & q="$q $!"; sleep ${STEP:-0.05}; done; sleep 0.1; done; wait $q; done
awk '{n[$1]++; o[$1]+=($3!="000"); if($3!="000")s[$1]=s[$1]" "$4} END{for(v in n)print v,"открылось",o[v]"/"n[v],s[v]}' $T/out
i=0; for v in $V; do i=$((i+1)); echo "$v какой порт ответил:$(awk '$5 != "0" && /ответил/ {for(j=1;j<=NF;j++) if($j=="ответил") printf " %s", $(j+1)}' $T/r$i)"; done
