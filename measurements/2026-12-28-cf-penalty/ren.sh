# ren.sh КУДА ВЫХОД СКОЛЬКО — смена адреса до нужного AS, на каждом — проба (tg4)
cd /data/local/tmp/un; M=/data/adb/modules/vpn-to-hotspot-usb; O=$1; : > $O; cp tg4 tg; n=1
net() { $M/bin/vtgid-arm64 3998 -c "curl -s -m 5 'http://ip-api.com/line/?fields=as'"; }
pr() { rm -f rp; sh un2.sh l3 /data/local/tmp/un/rp 1 2>>$O; grep -v КОНЕЦ rp >> $O; }
pr
while [ $n -le $3 ]; do sh $M/webctl.sh net-renew >/dev/null 2>&1; e=""; i=0; while [ $i -lt 20 ]; do sleep 2; e=$(net); case "$e" in AS*) break;; esac; i=$((i+1)); done; sleep 3; pr; case "$e" in *$2*) break;; esac; n=$((n+1)); done; echo "# КОНЕЦ" >> $O
