#!/system/bin/sh
# QUIC к Meta: варианты подделки, каждый — своя копия nfqws2 (очереди 281…), своя группа; все варианты одновременно, порядок случайный. Модуль не меняется.
# sh qv.sh КРУГОВ 'имя=приём' …   (приём — после --payload=quic_initial; пусто — без обхода)
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/qv; rm -rf $T; mkdir -p $T; I="iptables -w 2"; N=$1; shift
for p in $(pidof nfqws2-arm64); do tr '\0' '\n' < /proc/$p/cmdline | grep -qx -e '--qnum=200' && tr '\0' '\n' < /proc/$p/cmdline > $T/a; done
base() { awk -v q=$1 '/^--filter-/ { exit } { if ($0 ~ /^--qnum=/) $0 = "--qnum=" q; if ($0 == "--uid=0") $0 = "--uid=0:3998"; if ($0 != "3998") print }' $T/a; }
rul() { $I -t nat $1 OUTPUT $2 -j RETURN; $I $1 OUTPUT $2 --dport 443 -j ACCEPT; $I -t mangle $1 VPN_ZAPRET $2 -j RETURN
  [ -z "$3" ] || $I -t mangle $1 POSTROUTING $2 -m mark ! --mark 0x40000000/0x40000000 --dport 443 -m connbytes --connbytes 1:12 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num $3 --queue-bypass; }
off() { trap '' INT TERM HUP; g=0; while [ $g -lt $n ]; do o="-p udp -m owner --uid-owner 0 --gid-owner $((3970+g))"; rul -D "$o" $((281+g)); g=$((g+1)); done; kill $NP; }
trap 'off 2>/dev/null; rm -rf $T' EXIT; trap 'exit 1' INT TERM HUP
n=0; NP=""; for v in "$@"; do t="${v#*=}"; echo "${v%%=*}" > $T/n.$n; G="-p udp -m owner --uid-owner 0 --gid-owner $((3970+n))"
  if [ -n "$t" ]; then set -f; $(base $((281+n))) --filter-udp=443 --filter-l7=quic --payload=quic_initial $t > $T/nq.$n 2>&1 & NP="$NP $!"; set +f; rul -I "$G" $((281+n)); else rul -I "$G" ""; fi; n=$((n+1)); done
sleep 1.5; for p in $NP; do kill -0 $p 2>/dev/null || { echo "nfqws2 не встал"; tail -n 3 $T/nq.*; exit 1; }; done
g() { o=$($M/bin/vtgid-arm64 $((3970+$1)) -c "$M/bin/curl -sk -o /dev/null -m 2.8 --http3-only --resolve $2:443:$3 -w '%{time_appconnect}' https://$2/"); echo "$(cat $T/n.$1) $3 $o" >> $T/r.$4; }
P="www.instagram.com=57.144.74.192 scontent-arn2-1.cdninstagram.com=31.13.72.53 scontent-hel3-1.cdninstagram.com=157.240.205.63 scontent.cdninstagram.com=57.144.150.192 test-gateway.instagram.com=57.144.74.196"
k=0; while [ $k -lt $N ]; do W=""; for p in $P; do for i in $(seq 0 $((n-1)) | awk -v s=$RANDOM 'BEGIN{srand(s)} {print rand(), $1}' | sort | cut -d' ' -f2); do g $i ${p%=*} ${p#*=} $k.$i.${p#*=} & W="$W $!"; done; sleep 0.1; done; [ -n "$W" ] || exit 1; wait $W; k=$((k+1)); done
cat $T/r.* | awk '{n[$1]++; m[$1" "$2]++; if ($3>0) {ok[$1]++; if ($3<0.6) f[$1]++; y[$1" "$2]++}} END {for (v in n) {printf "%-10s %d/%d с первого пакета %d |", v, ok[v], n[v], f[v]; for (x in m) {split(x,z," "); if (z[1]==v) printf " %s %d/%d", z[2], y[x], m[x]}; print ""}}' | sort
