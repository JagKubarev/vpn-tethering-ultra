# запуск: run.sh кругов файл "варианты" [pcap]; ждёт, если рядом минута сторожа (:00/:15/:30/:45)
export D=/data/local/tmp/rc1222; m=$(date +%M | sed 's/^0//')
case $((m % 15)) in 14) while [ $(( $(date +%M | sed 's/^0//') % 15 )) != 0 ]; do sleep 1; done; sleep 10 ;; esac
export H=${H:-rr1---sn-5go7yner.googlevideo.com} N=$1 PAR=${PAR:-5} TO=${TO:-4} OUT=$2 VARS="$3" PCAP=$4
export RACKS="${RK:-173.194.151.69 173.194.160.163 173.194.164.210 173.194.164.245 74.125.104.199 74.125.104.232 74.125.108.101 74.125.110.138 74.125.110.166 74.125.111.117 74.125.154.197 74.125.99.101 74.125.13.132}"
timeout 85 sh $D/fr.sh; sleep 2; echo "остатки:"; iptables -t mangle -S | grep -E 'gid-owner 39[3-7]'; iptables -t nat -S OUTPUT | grep 3961; date +%T
