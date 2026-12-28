# rep.sh N — новый адрес, только этап names, приёмы в волну; N раз
cd /data/local/tmp/un; M=/data/adb/modules/vpn-to-hotspot-usb; pkill -f "trg2.s[h]"; sleep 8; t=0; : > rep.log
while [ $t -lt $1 ]; do t=$((t+1)); a0=$(sed -n 's/^wan=//p' $M/status); sh $M/webctl.sh net-renew >/dev/null 2>&1; sleep 25; i=0; while [ $i -lt 15 ]; do curl -s -m 4 -o /dev/null http://www.google.com/generate_204 && break; sleep 2; i=$((i+1)); done
echo "== попытка $t $(date +%T)" >> rep.log; WT=20 sh trg3.sh names; cat trg.log >> rep.log; cut -d" " -f2 trg.mon | uniq -c >> rep.log; mkdir -p r$t; cp wave.* bad.* trg.mon trg.log r$t/ 2>/dev/null; done; echo ВСЁ >> rep.log
