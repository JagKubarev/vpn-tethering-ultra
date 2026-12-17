#!/system/bin/sh
# Шортсы: обрывы видео посреди ответа. Фаза A — как есть (QUIC с подделкой), фаза B — QUIC YouTube закрыт своим правилом.
[ "$(id -u)" = 0 ] || exit 1
W=/data/local/tmp/shs1217; mkdir -p $W; cd $W || exit 1
CT=/data/adb/modules/vpn-to-hotspot-usb/bin/conntrack-arm64; L=/data/local/tmp/vpn_tether.log
IF=rmnet_data2; YU=10200; N=${1:-40}; STEP=${2:-7}
NETS="net 74.125.0.0/16 or net 173.194.0.0/16 or net 172.217.0.0/16 or net 142.250.0.0/15 or net 192.178.0.0/15 or net 188.170.0.0/16 or net 209.85.0.0/16 or net 108.177.0.0/17 or net 64.233.160.0/19"
ctloop() {
  while [ -f $W/run ]; do
    t=$(date +%s.%N | cut -c1-14)
    $CT -L -p tcp --dport 443 2>/dev/null | awk -v t="$t" '/src=10\.189\./ { m=0; s=""; d=""; sp=""; st=$4; to=$3; n=0; b=0
      for(i=1;i<=NF;i++){ split($i,kv,"="); if(kv[1]=="mark") m=kv[2]; else if(kv[1]=="dst"&&d=="") d=kv[2]; else if(kv[1]=="sport"&&sp=="") sp=kv[2];
        else if(kv[1]=="packets"){n++; p[n]=kv[2]} else if(kv[1]=="bytes"){b++; y[b]=kv[2]} }
      if (int(m/268435456)%2==1) print t, "T", sp, d, st, to, p[1], y[1], p[2], y[2] }' >> $W/ct.txt
    $CT -L -p udp --dport 443 2>/dev/null | awk -v t="$t" '/src=10\.189\./ { d=""; sp=""; n=0; b=0
      for(i=1;i<=NF;i++){ split($i,kv,"="); if(kv[1]=="dst"&&d=="") d=kv[2]; else if(kv[1]=="sport"&&sp=="") sp=kv[2];
        else if(kv[1]=="packets"){n++; p[n]=kv[2]} else if(kv[1]=="bytes"){b++; y[b]=kv[2]} }
      print t, "U", sp, d, "-", $3, p[1], y[1], p[2], y[2] }' >> $W/ct.txt
    sleep 1
  done
}
phase() {
  echo "PHASE $1 $(date +%s) $(date +%T)" >> $W/marks.txt
  i=0; n=$N; [ "$1" = A ] && n=${NA:-$N}
  while [ $i -lt $n ]; do
    input swipe 608 1900 608 600 180
    echo "SWIPE $(date +%s) $1 $i" >> $W/marks.txt
    sleep $STEP; i=$((i + 1))
  done
}
rm -f $W/*; : > $W/run
LB=$(wc -l < $L)
tcpdump -i $IF -n -s 80 -U -w $W/cap.pcap "tcp port 443 and ($NETS)" 2>/dev/null & TP=$!
ctloop & CP=$!
am force-stop com.google.android.youtube; sleep 2
am start -a android.intent.action.VIEW -d https://www.youtube.com/shorts com.google.android.youtube >/dev/null 2>&1
sleep 8
phase A
iptables -I OUTPUT 1 -p udp --dport 443 -m owner --uid-owner $YU -j REJECT --reject-with icmp-port-unreachable
echo "QUICOFF $(date +%s)" >> $W/marks.txt
phase B
iptables -D OUTPUT -p udp --dport 443 -m owner --uid-owner $YU -j REJECT --reject-with icmp-port-unreachable
echo "END $(date +%s)" >> $W/marks.txt
sleep 3
rm -f $W/run; kill $TP 2>/dev/null; wait $CP 2>/dev/null
am force-stop com.google.android.youtube
tail -n +$((LB + 1)) $L > $W/log.txt
echo "готово: $(wc -l < $W/ct.txt) строк ct, pcap $(wc -c < $W/cap.pcap) Б; правило снято: $(iptables -S OUTPUT | grep -c "uid-owner $YU")"
