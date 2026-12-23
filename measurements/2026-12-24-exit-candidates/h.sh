#!/system/bin/sh
# Стенд: TLS (адрес имя группа) напрямую дважды и через WARP; фронт Google -> script.google.com
V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; G=3970; W=$(ip route get 77.88.8.8 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1); L=/data/local/tmp/vt_h; O=/data/local/tmp/vt_ho; : > $O
R="OUTPUT -m owner --gid-owner $G -j RETURN"; iptables -t nat -I $R; trap 'iptables -t nat -D $R; rm -f $L $O' EXIT
q() { $V $G -c "curl -s -k -o /dev/null -m 6 --interface $1 --resolve $3:443:$2 -w '%{time_appconnect} %{http_code}' https://$3/" | awk '{print ($1>0?"TLS/" $2:"нет")}'; }
for k in 1 2; do while read -r ip h g; do ( echo "$g $h $k $(q $W $ip $h)" >> $O ) & [ $k = 1 ] && ( echo "$g $h w $(q warp0 $ip $h)" >> $O ) & done < $L; wait; done
awk '{k=$1" "$2; if(!(k in s))n[++c]=k; s[k]=1; r[k,$3]=$4} END{for(i=1;i<=c;i++) print n[i], "| напрямую", r[n[i],1], r[n[i],2], "| WARP", r[n[i],"w"]}' $O | sort
g=$(grep ' www.google.com ' $L | cut -d' ' -f1)
for k in 1 2 3; do echo "фронт: имя www.google.com, Host script.google.com: $($V $G -c "curl -s -o /dev/null -m 8 --interface $W --resolve www.google.com:443:$g -H 'Host: script.google.com' -w '%{http_code} -> %{redirect_url} %{time_total}с' https://www.google.com/macros/s/x/exec" | cut -c1-120)"; done
