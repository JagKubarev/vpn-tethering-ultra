# Запись для вопроса «не рвёт ли модуль соединение, на которое сервер уже коротко ответил» (yt_dead_scan, br < 8192).
# sh rec.sh on | off | status. TCP 443 к сетям Google, первые 120 байт кадра (адреса, seq/ack, длины; имени сайта там нет). Час, потом сама
# останавливается; не больше 5 файлов по 20 МБ (старые затираются). На телефоне, наружу не отправляется
D=/data/local/tmp/vtsa; P=$D/pid
alive() { [ -s $P ] && tr '\0' ' ' < /proc/$(cat $P)/cmdline 2>/dev/null | grep -q "$D/sa.pcap"; }
case "$1" in
on) alive && { echo "уже пишет"; exit 0; }
    mkdir -p $D
    F="tcp port 443 and (net 74.125.0.0/16 or net 172.217.0.0/16 or net 173.194.0.0/16 or net 142.250.0.0/15 or net 209.85.128.0/17 or net 64.233.160.0/19 or net 216.58.192.0/19)"
    setsid sh -c "echo \$\$ > $P; exec timeout 3600 tcpdump -i any -n -s 120 -U -C 20 -W 5 -w $D/sa.pcap '$F'" </dev/null >$D/err 2>&1 &
    sleep 2; alive && echo "пишет до $(date -d @$(($(date +%s) + 3598)) +%T)" || { echo "не запустилась"; cat $D/err; } ;;
off) for p in $(pidof tcpdump); do grep -q "$D/sa.pcap" /proc/$p/cmdline && kill $p; done; sleep 1;   # не timeout: tcpdump его переживал и писал всю ночь
     cp /data/local/tmp/vpn_tether.log.prev /data/local/tmp/vpn_tether.log /data/local/tmp/vpn_tether_ytrace.log $D/ 2>/dev/null; chmod -R a+rX $D; ls -l $D ;;
*) alive && echo "пишет" || echo "не пишет"; cat $D/err; ls -l $D ;;
esac
