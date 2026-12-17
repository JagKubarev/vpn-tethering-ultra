#!/system/bin/sh
# Долгий замер 17.12: как долго стойки из списка малого окна молчат без окна. Раз в STEP с — круг gz.sh (v6 без окна,
# K попыток на стойку). Стойки: 15 исходных + новые из журнала демона («…: стойке NET малое окно»). Итог по кругу — в L.
[ "$(id -u)" = 0 ] || exit 1
S=/data/local/tmp/gzsrc; D=/data/local/tmp/gz1; L=$D/long; mkdir -p $L
LOG=/data/local/tmp/vpn_tether.log; RL=/data/local/tmp/vpn_tether_ytramp.list
ROUNDS=${ROUNDS:-16}; STEP=${STEP:-1800}; K=${K:-3}
BASE="173.194.151.69 173.194.160.163 173.194.160.161 173.194.164.210 173.194.164.245 173.194.6.133 74.125.104.199 74.125.104.232 74.125.108.101 74.125.110.138 74.125.110.166 74.125.111.117 74.125.111.131 74.125.154.197 74.125.99.101"
echo $$ > $L/pid
r=1
while [ $r -le $ROUNDS ]; do
    t0=$(date +%s)
    NEW=$(cat $LOG.prev $LOG 2>/dev/null | grep -oE 'YouTube: [0-9.]+ — сервер дважды принял ClientHello' | grep -oE '[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+' | sort -u)
    R=$(for ip in $BASE $NEW; do echo $ip; done | sort -u | tr '\n' ' ')
    cp $RL $L/list.$r 2>/dev/null
    RACKS="$R" N=$K VARS=v6 sh $S/gz.sh
    cp $D/gz.txt $L/gz.$r.txt; cp $D/gz.pcap $L/gz.$r.pcap 2>/dev/null
    echo "$r $t0 $(date +%T) $(grep -c '^R .* v6 .* 204 ' $D/gz.txt)/$(grep -c '^R ' $D/gz.txt)" >> $L/rounds.txt
    r=$((r + 1))
    [ $r -le $ROUNDS ] || break
    w=$((t0 + STEP - $(date +%s))); [ $w -gt 0 ] && sleep $w
done
echo "готово $(date +%T)" >> $L/rounds.txt
