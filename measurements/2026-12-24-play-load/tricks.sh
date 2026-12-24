#!/system/bin/sh
# Имя …gvt1.com на стойке: какой приём nfqws2 снимает потолок ~305 КБ/с. sh tricks.sh СЕК ПРОПУСТИТЬ_ССЫЛОК ССЫЛОК варианты…
# gvt/gv — путь модуля; cgvt — кэш с именем gvt1; rgvt/rgv — гонка; остальные — свой nfqws2 (малое окно как у модуля, другой приём)
[ "$(id -u)" = 0 ] || exit 1
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/plb; W=$(grep '^wan=' $M/status | cut -d= -f2); I="iptables -w 2"; VG=$M/bin/vtgid-arm64; C=$D/curl
S=$1; SK=$2; LN=$3; shift 3; GR=3971-3985; NP=""; cp $M/bin/curl $C; chmod 755 $C $D
QR="-o $W -p tcp --dport 443 -m mark ! --mark 0x40000000/0x40000000"   # все пакеты, как у модуля: с первыми 40 окно остаётся крошечным, скорость 30–70 КБ/с
trick() { case ${1#w_} in   # w_ПРИЁМ — то же без малого окна
 mod|modgv) echo x ;;   # весь набор профилей модуля + новый профиль gvt1 (modgv — с именем googlevideo)
# половинки и миксы (вечер 24.12): s — STUN, m — max.ru; t — метка времени, a — ack, 5 — md5sig, l — TTL 9; цифра — копий
 st1) echo "--lua-desync=fake:blob=vt_v6_stun:tcp_ts=-10000:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
 sa2) echo "--lua-desync=fake:blob=vt_v6_stun:repeats=2:tcp_ack=-66000 --lua-desync=multisplit:pos=midsld" ;;
 s52) echo "--lua-desync=fake:blob=vt_v6_stun:repeats=2:tcp_md5 --lua-desync=multisplit:pos=midsld" ;;
 sl2) echo "--lua-desync=fake:blob=vt_v6_stun:repeats=2:ip_ttl=9 --lua-desync=multisplit:pos=midsld" ;;
 ma2) echo "--lua-desync=fake:blob=vt_v6_max:repeats=2:tcp_ack=-66000 --lua-desync=multisplit:pos=midsld" ;;
 sta) echo "--lua-desync=fake:blob=vt_v6_stun:tcp_ts=-10000:fool=fool_nots --lua-desync=fake:blob=vt_v6_stun:tcp_ack=-66000 --lua-desync=multisplit:pos=midsld" ;;
 st5) echo "--lua-desync=fake:blob=vt_v6_stun:tcp_ts=-10000:fool=fool_nots --lua-desync=fake:blob=vt_v6_stun:tcp_md5 --lua-desync=multisplit:pos=midsld" ;;
 mix) echo "--lua-desync=fake:blob=vt_v6_stun:tcp_ts=-10000:fool=fool_nots --lua-desync=fake:blob=vt_v6_stun:tcp_ack=-66000 --lua-desync=fake:blob=vt_v6_max:tcp_ts=-10000:fool=fool_nots --lua-desync=fake:blob=vt_v6_max:tcp_ack=-66000 --lua-desync=multisplit:pos=midsld" ;;
 zts) echo "--lua-desync=fake:blob=0x00000000:repeats=2:tcp_ts=-10000:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
 stun) echo "--lua-desync=fake:blob=vt_v6_stun:repeats=2:tcp_ts=-10000:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
 max) echo "--lua-desync=fake:blob=vt_v6_max:repeats=2:tcp_ts=-10000:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
 mseq) echo "--lua-desync=fake:blob=vt_v6_max:repeats=2:tcp_seq=-10000 --lua-desync=multisplit:pos=midsld" ;;
 gts) echo "--lua-desync=fake:blob=tls_google:repeats=2:tcp_ts=-10000:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
 ack) echo "--lua-desync=fake:blob=0x00000000:tcp_ack=-66000:tcp_ts_up:repeats=2:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
 z6) echo "--lua-desync=fake:blob=0x00000000:tcp_seq=-10000:repeats=6 --lua-desync=multisplit:pos=midsld" ;;
 dis) echo "--lua-desync=fake:blob=0x00000000:tcp_seq=-10000:repeats=2 --lua-desync=multidisorder:pos=1,midsld" ;;
 hfs) echo "--lua-desync=hostfakesplit:repeats=2:tcp_seq=-10000:host=google.com" ;;
 v6) echo "--lua-desync=fake:blob=vt_v6_stun:repeats=2:tcp_ts=-10000:fool=fool_nots --lua-desync=fake:blob=vt_v6_max:repeats=2:tcp_ts=-10000:fool=fool_nots --lua-desync=multisplit:pos=midsld" ;;
 non) echo "--lua-desync=vt_wssize_ramp:wsize=1:scale=1" ;;
 cut) echo "--lua-desync=multisplit:pos=1,sniext+1,host+2,midsld,endhost-2" ;;
 sp) echo "--lua-desync=fake:blob=0x00000000:tcp_seq=-10000:repeats=2 --lua-desync=multisplit:pos=1,host+1,midsld,endsld" ;;
 par) echo "--lua-desync=fake:blob=tls_clienthello_sochi_park:tcp_seq=-10000:repeats=2 --lua-desync=multisplit:pos=midsld" ;;
 goo) echo "--lua-desync=fake:blob=tls_google:tcp_seq=-10000:repeats=2 --lua-desync=multisplit:pos=midsld" ;;
 esac; }
clean() { trap '' INT TERM HUP; [ -n "$NP" ] && kill $NP; i=0; for v in $VS; do i=$((i+1)); $I -t mangle -D POSTROUTING -m owner --gid-owner $((3973+i)) $QR -j NFQUEUE --queue-num $((263+i)) --queue-bypass; done
 $I -t mangle -D VPN_ZAPRET -m owner --gid-owner 3973-3985 -j RETURN; $I -t nat -D OUTPUT -p tcp --dport 443 -m owner --gid-owner 3971 -j REDIRECT --to-ports 5358
 $I -t nat -D OUTPUT -m owner --gid-owner $GR -j RETURN; $I -t mangle -D OUTPUT -o $W -p tcp -m owner --gid-owner $GR -j CONNMARK --set-xmark 0x08000000/0x08000000; }
VS=""; for v in "$@"; do [ -n "$(trick $v)" ] && VS="$VS $v"; done
trap 'clean 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP
$I -t nat -I OUTPUT 1 -m owner --gid-owner $GR -j RETURN; $I -t nat -I OUTPUT 1 -p tcp --dport 443 -m owner --gid-owner 3971 -j REDIRECT --to-ports 5358
$I -t mangle -I OUTPUT 1 -o $W -p tcp -m owner --gid-owner $GR -j CONNMARK --set-xmark 0x08000000/0x08000000; $I -t mangle -I VPN_ZAPRET 1 -m owner --gid-owner 3973-3985 -j RETURN
for p in $(pidof nfqws2-arm64); do tr '\0' '\n' < /proc/$p/cmdline | grep -qx -e '--qnum=200' && A=$(tr '\0' ' ' < /proc/$p/cmdline); done
H=${A%%--filter-tcp*}; i=0; set -f
for v in $VS; do i=$((i+1)); q=$((263+i)); ra="--payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1"; case $v in w_*) ra="" ;; esac
 case $v in mod|modgv) R="--filter-tcp=443 --ipset=/data/local/tmp/vpn_tether_ytramp.list --out-range"
  n1="--filter-tcp=443 --ipset=/data/local/tmp/vpn_tether_ytramp.list --hostlist-domains=gvt1.com --out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1 --payload=tls_client_hello --lua-desync=fake:blob=vt_v6_stun:repeats=2:tcp_ts=-10000:fool=fool_nots --lua-desync=multisplit:pos=midsld --new"
  $(echo "$A" | sed "s/--qnum=200/--qnum=$q/; s#$R#$n1 $R#") > $D/nq.$v 2>&1 & NP="$NP $!"
  $I -t mangle -I POSTROUTING 1 -m owner --gid-owner $((3973+i)) $QR -j NFQUEUE --queue-num $q --queue-bypass; continue ;; esac
 $(echo "$H" | sed "s/--qnum=200/--qnum=$q/") --filter-tcp=443 --out-range=a $ra --payload=tls_client_hello $(trick $v) > $D/nq.$v 2>&1 & NP="$NP $!"
 $I -t mangle -I POSTROUTING 1 -m owner --gid-owner $((3973+i)) $QR -j NFQUEUE --queue-num $q --queue-bypass; done; set +f; sleep 1.2
for p in $NP; do kill -0 $p 2>/dev/null || { tail -n 2 $D/nq.*; exit 1; }; done
grep ' список$' $D/racks | tail -n +$((SK+1)) | head -n $LN > $D/r.t
while read -r id h a l; do for v in "$@"; do
 g=3972; f="--interface $W"; hh=$h; aa=$a; ii=$id; i=0; for x in $VS; do i=$((i+1)); [ $x = $v ] && g=$((3973+i)); done
 case $v in rg*) g=3971; f="" ;; cgvt) set -- "$@"; r=$(grep ' нет$' $D/racks | head -1); ii=${r%% *}; r=${r#* }; hh=${r%% *}; r=${r#* }; aa=${r%% *} ;; esac
 n=${hh%googlevideo.com}gvt1.com; case $v in gv|rgv|modgv) n=$hh ;; esac
 u=$(grep "^$ii " $D/urls | cut -d' ' -f2-); P=${u#https://$hh}
 printf 'url = "https://%s%s&range=0-8999999"\nheader = "Host: %s"\noutput = "/dev/null"\n' "$n" "$P" "$hh" > $D/kn; chmod 644 $D/kn
 echo "$(date +%T) $aa $v $($VG $g -c "$C -s -k --http1.1 $f -m $S --resolve $n:443:$aa -K $D/kn -w '%{http_code} %{size_download} Б tls %{time_appconnect} %{speed_download} Б/с'" < /dev/null)"
done; done < $D/r.t; rm -f $D/kn
