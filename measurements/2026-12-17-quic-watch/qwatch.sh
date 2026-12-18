#!/system/bin/sh
# Наблюдатель 17.12: замерзает ли QUIC (UDP 443) посреди ответа. Раз в секунду conntrack (счётчики пакетов/байт в обе
# стороны) + сокеты YouTube из ss; пишет строку только когда счётчики потока изменились. Ничего не меняет в сети.
# Метки: Y — сокет YouTube телефона, P — другое приложение телефона, R — раздача (адрес источника не телефона).
# Запуск: nohup sh /data/local/tmp/qw/qwatch.sh &  стоп: kill $(cat /data/local/tmp/qw/pid). Сам выходит через $DUR с.
[ "$(id -u)" = 0 ] || exit 1
D=/data/local/tmp/qw; DUR=${DUR:-10800}; mkdir -p $D; echo $$ > $D/pid
C=/data/adb/modules/vpn-to-hotspot-usb/bin/conntrack-arm64; [ -x $C ] || C=conntrack
end=$(( $(date +%s) + DUR ))
while [ "$(date +%s)" -lt $end ]; do
    echo "T $(cut -d' ' -f1 /proc/uptime) $(date +%T)"
    $C -L -p udp --dport 443 2>/dev/null
    ss -uanp 2>/dev/null | grep 'android.youtube' | awk '{print "S", $4}'
    sleep 1
done | awk '
/^T / { if (ts != "") flush(); ts = $2; clk = $3; delete yt; n = 0; next }
/^S / { sub(/.*:/, "", $2); yt[$2] = 1; next }
/^udp/ {
    for (i = 1; i <= NF; i++) { split($i, kv, "="); k = kv[1]; v = kv[2]
        if (k == "src" && !s1) s1 = v; else if (k == "src") s2 = v
        else if (k == "dst" && !d1) d1 = v; else if (k == "dst") d2 = v
        else if (k == "sport" && !sp) sp = v
        else if (k == "packets" && op == "") op = v; else if (k == "packets") rp = v
        else if (k == "bytes" && ob == "") ob = v; else if (k == "bytes") rb = v }
    n++; L[n] = s1 " " d1 " " sp " " op " " ob " " rp " " rb " " d2
    s1 = s2 = d1 = d2 = sp = op = ob = rp = rb = ""; next }
function flush(  j, f, key, kind, cur) {
    delete seen
    for (j = 1; j <= n; j++) { split(L[j], f, " ")
        key = f[2] ":" f[3]; seen[key] = 1
        kind = (f[1] != f[8]) ? "R" : ((f[3] in yt) ? "Y" : "P")
        if (key in ykind && ykind[key] == "Y") kind = "Y"; ykind[key] = kind
        cur = f[4] " " f[5] " " f[6] " " f[7]
        if (last[key] != cur) { print ts, clk, kind, f[2], f[3], cur; last[key] = cur } }
    for (key in last) if (!(key in seen)) { print ts, clk, "X", key; delete last[key]; delete ykind[key] }
    fflush()
}' > $D/qw.txt
rm -f $D/pid
