#!/system/bin/sh
# Стенд 17.12 23:30: что вызывает фазу «заморозки через 2 с». Контроль — закачки dl.google.com (16 МБ за ≤10 с, 192.178.40.7):
# gv — имя googlevideo через ядро v6 (aks2), dl — настоящее имя dl.google.com без обхода. Вызовы: Q — QUIC Initial с открытым
# googlevideo к 14 стойкам ×2 (gq4.sh raw), T — TCP ClientHello с открытым googlevideo к 14 стойкам ×2 (gza.sh z).
# Порядок: контроль, Q, замеры 4 мин, пауза 15 мин, контроль, T, замеры 4 мин, пауза 15 мин, контроль. gid 3982, очередь 213.
[ "$(id -u)" = 0 ] || exit 1
D=/data/local/tmp/gz3; O=$D/prov.txt; IP=192.178.40.7
R="173.194.151.69 173.194.160.163 173.194.160.161 173.194.164.210 173.194.164.245 74.125.104.199 74.125.104.232 74.125.108.101 74.125.110.138 74.125.110.166 74.125.111.117 74.125.111.131 74.125.154.197 74.125.99.101"
URL=/linux/direct/google-chrome-stable_current_amd64.deb
dl() {   # фаза метка
    for c in gv dl; do
        h=rr1---sn-5go7yner.googlevideo.com; v=aks2; [ $c = dl ] && { h=dl.google.com; v=z; }
        H=$h URL=$URL G=3982 D=$D Q=213 N=1 RACKS=$IP VARS=$v sh $D/gza.sh
        # на поток: байт от сервера, сколько с шли данные (по захвату)
        r=$(tcpdump -nn -r $D/gz.pcap "src host $IP and greater 100" 2>/dev/null | awk '{split($1,t,":"); s=t[1]*3600+t[2]*60+t[3]; for(i=1;i<=NF;i++) if($i=="length") b+=$(i+1); if(!f) f=s; l=s} END {printf "%.1f %.1f", b/1048576, l-f}')
        echo "$1 $2 $(date +%T) $c $r $(grep '^R ' $D/gz.txt | awk '{print $5, $NF}')" >> $O
    done
}
quiet() { sleep $1; }
: > $O
echo "старт $(date +%T)" >> $O
dl base1 1; dl base1 2; dl base1 3
VARS=raw RACKS="$R" N=2 D=$D sh $D/gq4.sh >/dev/null 2>&1; echo "вызов Q $(date +%T): $(awk '$3 == "raw"' $D/gq4.txt | wc -l) попыток" >> $O
i=1; while [ $i -le 8 ]; do dl afterQ $i; i=$((i + 1)); done
quiet 900
dl base2 1; dl base2 2; dl base2 3
G=3982 D=$D Q=213 N=2 RACKS="$R" VARS=z sh $D/gza.sh; echo "вызов T $(date +%T): $(grep -c '^R ' $D/gz.txt) попыток" >> $O
i=1; while [ $i -le 8 ]; do dl afterT $i; i=$((i + 1)); done
quiet 900
dl base3 1; dl base3 2; dl base3 3
echo "готово $(date +%T)" >> $O
