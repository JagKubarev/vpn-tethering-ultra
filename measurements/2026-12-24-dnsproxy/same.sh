# same.sh — одни и те же имена у 8.8.8.8 и 8.8.4.4 (JSON, свежее соединение), по 3 раза вперемежку; имена — same.names (положить как names), разбор same.py
T=/data/local/tmp/vtsame; cd $T || exit 1; M=/data/adb/modules/vpn-to-hotspot-usb; VG=$(ls $M/bin/vtgid-arm* | head -n 1); C=$(command -v curl || ls $M/bin/curl)
ca=/apex/com.android.conscrypt/cacerts; [ -d $ca ] || ca=/system/etc/security/cacerts
for a in 8.8.8.8 8.8.4.4; do for t in A AAAA HTTPS; do while read n; do printf 'url="https://%s/resolve?name=%s&type=%s"\nwrite-out="\\n"\n' $a $n $t; done < names > cfg.$a.$t; done; done
for r in 1 2 3; do for a in 8.8.8.8 8.8.4.4; do for t in A AAAA HTTPS; do $VG 3999 -c "$C -s -m 8 --capath $ca -K $T/cfg.$a.$t" > out.$a.$t.$r & done; done; wait; done
