#!/system/bin/sh
D=/data/local/tmp/vtports1812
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
    rm -f "$D/188.170.166.77.req" "$D/go" "$D/pkt.tmp"
    rmdir lock
    date +%s > finishedretry
    echo CLEAN
}
trap clean EXIT
trap 'exit 5' INT TERM HUP
printf '%s/32\n' 188.170.166.77 >ramp.list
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

out=results$batch.csv
echo 'epoch,round,mode,ip,offset,http,code,mime,bytes,connect,tls,first,total,rc,remote,port,queued,syn,last,win1,win0,rx,packets,after2,after23,film' >"$out"
cat >plan <<'EOF'
7 38484 38498
15 57152 57150
3 38652 38636
18 33152 33158
12 48538 48526
4 44674 44688
16 44760 44744
1 49990 49992
20 52276 52290
9 56562 56548
10 48546 48540
17 41918 41914
6 45708 45696
14 54086 54072
11 49096 49084
5 58472 58474
19 33888 33876
8 53306 53318
13 42148 42146
2 53788 53802
EOF
while read slot vport rport; do
    ready && network && [ ! -e STOP ] || exit 11
    ip=188.170.166.77
    addr=$(/system/bin/ip -4 route get "$ip" | awk -v w="$W" 'NR==1 {for(i=1;i<NF;i++){if($i=="dev")dev=$(i+1);if($i=="src")src=$(i+1)}if(dev==w)print src}')
    [ -n "$addr" ] || exit 14
    h=rr2---sn-hxb54vo-v8cs.googlevideo.com
    src=eRsGyueVLvQ
    low=$(((slot-1)%4*2097152)); high=$((low+8388607))
        U=$(sed "s#https://[^/]*#https://$h#" "$src.url")
        case "$U" in "https://$h/videoplayback?"*) ;; *) exit 10;; esac
        case "$U" in *'"'*|*'\'*) exit 10;; esac
        len=$(grep -oE 'clen=[0-9]+' "$src.url" | head -1 | cut -d= -f2)
        [ "$len" -gt "$high" ] || exit 10
        printf 'url = "%s"\nrange = "%s-%s"\n' "$U" "$low" "$high" >"$ip.req"
    tcpdump -B 4096 -nn -tt -S -l -s 96 -i "$W" "tcp port 443 and host $ip" >pkt.tmp 2>cap.err &
    P=$!
    sleep 0.3
    kill -0 "$P" || exit 12
    rm -f go
    pids=
    modes="v6 ramp"
    [ $((slot%2)) -eq 0 ] && modes="ramp v6"
    for mode in $modes; do
        if [ "$mode" = ramp ]; then gid=3970; bindport=$rport; else gid=3971; bindport=$vport; fi
        (
            i=0
            while [ ! -f go ]; do sleep 0.005; i=$((i+1)); [ "$i" -lt 500 ] || exit 13; done
    "$G" "$gid" -c "$C -4 -s --local-port $bindport --interface $addr --capath /system/etc/security/cacerts --http1.1 --resolve $h:443:$ip -K $D/$ip.req --max-filesize 8388608 --connect-timeout 7 --speed-limit 1 --speed-time 8 -m 60 -o /dev/null -w '%{http_version},%{http_code},%{content_type},%{size_download},%{time_connect},%{time_appconnect},%{time_starttransfer},%{time_total},%{exitcode},%{remote_ip},%{local_port}'" >"$mode.res"
        ) </dev/null &
        pids="$pids $!"
    done
    sleep 0.1
    start217=$(num 217); start218=$(num 218)
    when=$(stamp)
    : >go
    for x in $pids; do wait "$x"; done
    end217=$(num 217); end218=$(num 218)
    sleep 0.3
    kill -INT "$P"; wait "$P"; P=
    grep dropped cap.err | tee -a "drops$batch.txt"
    for mode in v6 ramp; do
        if [ "$mode" = ramp ]; then before=$start218; after=$end218; else before=$start217; after=$end217; fi
        res=$(cat "$mode.res")
        [ -n "$res" ] || exit 13
        echo >>"$mode.res"
        IFS=, read http code mime size conn tls first total rc remote port <"$mode.res"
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

        echo "$when,$slot,$mode,$ip,$low,$res,$((after-before)),$capture,$src" >>"$out"
        echo "$slot $mode $port $code $size $rc $capture"
        if [ "$mode" = ramp ]; then expected=$rport; else expected=$vport; fi
        if [ "$port" -gt 0 ] && [ "$port" != "$expected" ]; then exit 15; fi
    done
done <plan
