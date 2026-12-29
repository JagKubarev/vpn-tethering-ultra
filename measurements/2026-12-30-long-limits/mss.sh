# mss.sh — тот же прогон с MSS 700 на портах стенда (правило в OUTPUT и POSTROUTING, счётчик печатаем): граница в пакетах или в байтах
R="-p tcp --sport 41000:44999 --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 700"; I="iptables -w 5 -t mangle"
trap '$I -L POSTROUTING -vn | grep TCPMSS; $I -D POSTROUTING $R' EXIT; $I -I POSTROUTING $R; TM=5 sh /data/local/tmp/un/run.sh ls1 tg10 r8 3
