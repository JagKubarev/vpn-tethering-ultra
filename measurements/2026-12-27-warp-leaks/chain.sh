cd /data/local/tmp; W=/data/adb/modules/vpn-to-hotspot-usb/bin/awg-arm64; N=${1:-170}
for i in 0 1; do ping -D -I warp$i -c $((N*2)) -i 0.5 -W 3 1.1.1.1 > chp$i & done
t0=$(date +%s); e=$((t0+N)); : > chh; while [ $(date +%s) -lt $e ]; do echo "$(($(date +%s)-t0)) $(($($W show warp1 latest-handshakes | awk '{print $2; exit}')-t0))" >> chh; sleep 1; done & 
while [ $(date +%s) -lt $e ]; do su -g 3999 0 -c "curl -s -k -m 6 --interface warp1 -o /dev/null -w '%{http_code} ' https://1.1.1.1/cdn-cgi/trace"; sleep 4; done; echo; wait
for i in 0 1; do echo "warp$i $(grep 'packet loss' chp$i | grep -oE '[0-9.]+% packet loss')"; sed -n 's/^\[\([0-9]*\).*time=.*/\1/p' chp$i | awk -v t=$t0 -v n=$N '{a[$1-t]=1}END{for(i=0;i<n;i++)printf "%s%s",a[i]?"+":".",(i%60==59)?"\n":"";print ""}'; done
echo "рукопожатия: $(awk '{print $2}' chh | sort -nu | tr '\n' ' ')"; grep -E 'не отвечает|снова отвечает|после WARP' vpn_tether.log | tail -4 | cut -c1-130; rm -f chp0 chp1 chh
