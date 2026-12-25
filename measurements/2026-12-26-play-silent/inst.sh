#!/system/bin/sh
# Одна установка из Play с записью пакетов (заголовки) к сетям Google. sh inst.sh СЕК пакет
cd /data/local/tmp; W=$(grep '^wan=' /data/adb/modules/vpn-to-hotspot-usb/status | cut -d= -f2); pm path $2 >/dev/null 2>&1 && { echo "уже стоит"; exit; }
tcpdump -i $W -s 100 -w sil.pcap 'port 443 and (net 74.125.0.0/16 or net 173.194.0.0/16 or net 188.170.166.0/24 or net 172.217.0.0/16 or net 192.178.0.0/15 or net 209.85.128.0/17 or net 142.250.0.0/15)' >/dev/null 2>&1 & D=$!; trap 'kill $D 2>/dev/null' EXIT; sleep 0.5; date +%T
n0=$(grep -c "Play:" vpn_tether.log); sh pl.sh $1 $2; kill $D; grep "Play:" vpn_tether.log | tail -n +$((n0+1)) | cut -c1-150; dumpsys battery | grep level; chmod 644 sil.pcap; ls -la sil.pcap
