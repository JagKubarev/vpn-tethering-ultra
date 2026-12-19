#!/system/bin/sh
D=/data/local/tmp/vt8m1812
cd "$D" || exit 1
umask 077
M=/data/adb/modules/vpn-to-hotspot-usb
ZAPRET2_DIR=$M/zapret2
. "$M/lib/zapret.sh"
IPT=/system/bin/iptables
W=rmnet_data2
C=$M/bin/curl
G=$M/bin/vtgid-arm64
set -f
[ "$(id -u)" = 0 ] || exit 1
[ "$(sh "$M/zapret/netid.sh" "$W" | head -1)" = 'mobile:25011|YOTA' ] || exit 2
if grep -Eq '^ *21[678] ' /proc/net/netfilter/nfnetlink_queue; then exit 3; fi
[ ! -f "results$1.csv" ] || exit 4
mkdir lock || exit 4
echo $$ > pid
A= B= T= P= chain= hook= thook=
clean() {
    if [ -n "$P" ]; then kill -INT "$P" 2>/dev/null; wait "$P" 2>/dev/null; fi
    if [ -n "$thook" ]; then "$IPT" -w 3 -t mangle -D POSTROUTING -o "$W" -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner 3970 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 218 --queue-bypass; fi
    if [ -n "$hook" ]; then "$IPT" -w 3 -t mangle -D POSTROUTING -o "$W" -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner 3971 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 217 --queue-bypass; fi
    if [ -n "$marked" ]; then "$IPT" -w 3 -t mangle -D OUTPUT -o "$W" -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner 3970-3971 -j CONNMARK --set-xmark 0x08000000/0x08000000; fi
    for pid in $A $B $T; do kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; done
    rm -f "$D/request" "$D/pkt.tmp" "$D/response.tmp"
    rmdir lock
    date +%s > finishedretry
    echo CLEAN
}
trap clean EXIT
trap 'exit 5' INT TERM HUP
printf '%s/32\n' 173.194.151.69 173.194.160.163 74.125.110.166 74.125.111.131 173.194.164.210 >ramp.list
ta=$(zapret2_scan_args vt_soft_crck_v6 218 "$D/ramp.list") || exit 6
"$M/bin/nfqws2-arm64" $ta >tcp.log 2>&1 &
T=$!
base=$(zapret2_scan_args vt_soft_crck_v6 217) || exit 6
"$M/bin/nfqws2-arm64" $base >two.log 2>&1 &
B=$!
sleep 1
ready() {
    kill -0 "$T" && grep -q '^ *218 ' /proc/net/netfilter/nfnetlink_queue && kill -0 "$B" && grep -q '^ *217 ' /proc/net/netfilter/nfnetlink_queue
}
ready || { tail -4 tcp.log; tail -4 two.log; exit 7; }
rule() { "$IPT" -w 3 -t mangle "$@" || exit 8; }
rule -I POSTROUTING 1 -o "$W" -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner 3970 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 218 --queue-bypass
thook=1
rule -I POSTROUTING 1 -o "$W" -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner 3971 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 217 --queue-bypass
hook=1
rule -I OUTPUT -o "$W" -p tcp --dport 443 -m owner --uid-owner 0 --gid-owner 3970-3971 -j CONNMARK --set-xmark 0x08000000/0x08000000
marked=1
stamp() { date +%s; }
num() { awk -v q="$1" '$1==q{print $8}' /proc/net/netfilter/nfnetlink_queue; }
network() {
    [ "$(grep '^wan=' "$M/status" | cut -d= -f2)" = "$W" ] &&
    [ "$(sh "$M/zapret/netid.sh" "$W" | head -1)" = 'mobile:25011|YOTA' ]
}

batch=$1
rounds=$2
out=results$batch.csv
echo 'epoch,round,mode,ip,offset,http,code,mime,bytes,connect,tls,first,total,rc,remote,port,queued,syn,last,win1,win0,rx,packets,after2,after23,film' >"$out"
once() {
    if [ "$1" = v6 ]; then q=217; g=3971; else q=218; g=3970; fi
    ready && network && [ ! -e STOP ] || exit 11
    tcpdump -nn -tt -S -l -s 96 -i "$W" "tcp and host $ip and port 443" >pkt.tmp 2>cap.err &
    P=$!
    sleep 0.25
    kill -0 "$P" || exit 12
    when=$(stamp)
    before=$(num "$q")
    read begin unused </proc/uptime
    echo 'dump-header = "response.tmp"' >>request
    "$G" "$g" -c "$C -4 -s --interface $W --capath /system/etc/security/cacerts --http1.1 --resolve $h:443:$ip -K $D/request --max-filesize 8388608 --connect-timeout 7 --speed-limit 1 --speed-time 8 -m 60 -o /dev/null -w '%{http_version},%{http_code},%{content_type},%{size_download},%{time_connect},%{time_appconnect},%{time_starttransfer},%{time_total},%{exitcode},%{remote_ip},%{local_port}'" >result.tmp
    read end unused </proc/uptime
    res=$(cat result.tmp)
    [ -n "$res" ] || exit 12
    after=$(num "$q")

    sleep 0.25
    kill -INT "$P" 2>/dev/null; wait "$P" 2>/dev/null; P=
    echo >>result.tmp
    IFS=, read http code mime size conn tls first total rc remote port < result.tmp
    capture=$(awk -v port="$port" -v ip="$ip" -v conn="$conn" '
        $2=="IP" && $4==">" {
            out=($5==ip ".443:"); peer=out?$3:$5; sub(/:$/,"",peer);sub(/^.*\./,"",peer)
            if(peer!=port) next
            if(out && $7=="[S]," && !syn) syn=$1
            for(i=8;i<NF;i++){
                val=$(i+1)+0
                if($i=="win" && out){if(val==1)small++;if(!val)zero++}
                if($i=="length" && !out && val>0){
                    bytes+=val;last=$1;pk++
                    if(syn && $1-syn-conn>2) a+=val
                    if(syn && $1-syn-conn>2.3) b+=val
                }
            }
        } END{printf "%s,%s,%d,%d,%d,%d,%d,%d",syn,last,small,zero,bytes,pk,a,b}' pkt.tmp)
    echo "$when,$slot,$1,$ip,$low,$res,$((after-before)),$capture,$src" >>"$out"
    echo "$batch $slot $1 $ip $code $size $rc $capture"
    if [ "$code" = 302 ]; then grep -i '^location:' response.tmp | cut -d/ -f3 | cut -d? -f1; fi
    if [ "$code" = 403 ] || [ "$code" = 302 ] || [ "$code" = 400 ]; then echo "$ip" >>"skip$batch"; fi
}
if [ "$batch" = A ]; then
cat >targetsA <<'EOF'
173.194.151.69 rr5---sn-aj5go5-53.googlevideo.com Y-rmzh0PI3c
173.194.160.163 rr3---sn-aj5go5-5i.googlevideo.com aqz-KE-bpKQ
74.125.110.166 rr1---sn-5go7yner.googlevideo.com WhWc3b3KhnY
74.125.111.131 rr3---sn-aj5goc-5x.googlevideo.com cQCznrRC9L0
173.194.164.210 rr2---sn-aj5goc-5j.googlevideo.com R6MlUcmOul8
EOF
fi
slot=1
case "$batch" in
    D) head -1 targetsB >targetsD; slot=6 ;;
    E) echo '74.125.111.131 rr3---sn-aj5goc-5x.googlevideo.com 398_QkIr1-lDPW0' >targetsE ;;
    F) echo '74.125.111.131 rr3---sn-aj5goc-5x.googlevideo.com 398_Q1fMMYyt0I4' >targetsF ;;
    M) cat targetsL >targetsM; slot=3 ;;
esac
while [ "$slot" -le "$rounds" ]; do
    while read ip h src; do
        if [ "$batch" != M ] && [ -f "skip$batch" ] && grep -Fxq "$ip" "skip$batch"; then continue; fi
        U=$(sed "s#https://[^/]*#https://$h#" "$src.url")
        case "$U" in "https://$h/videoplayback?"*) ;; *) exit 10;; esac
        case "$U" in *'"'*|*'\'*) exit 10;; esac
        len=$(grep -oE 'clen=[0-9]+' "$src.url" | head -1 | cut -d= -f2)
        [ "$len" -ge 8388608 ] || exit 10
        low=$(((slot-1)*2097152%(len-8388608+1))); high=$((low+8388607))
        printf 'url = "%s"\nrange = "%s-%s"\n' "$U" "$low" "$high" >request
        if [ $((slot%2)) = 1 ]; then once v6; once ramp; else once ramp; once v6; fi
    done <"targets$batch"
    slot=$((slot+1))
done
