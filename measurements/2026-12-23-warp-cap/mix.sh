# Чей потолок: один урезанный туннель (cap1), два урезанных сразу с разными ключами (cap2), один без приманки (free). ./two.sh кругов
. /data/local/tmp/tw_lib.sh; C=$M/bin/curl; [ -x $C ] || C=/system/bin/curl
dl() { for k in 1 2; do su 0 -g 3999 -c "$C -s -o /dev/null -m 8 --interface warp$1 'https://speed.cloudflare.com/__down?bytes=25000000'" 2>/dev/null & done; }
one() {   # имя_режима приманка туннели...
    m=$1; nm=$2; shift 2; ok=1; for n in "$@"; do up $n $(eval echo \${N$n:-$nm}) || ok=0; done
    if [ $ok = 0 ]; then echo "$(date +%T)|$m|нет рукопожатия"; down; return; fi
    for n in "$@"; do dl $n; done; sleep 2
    a8=$(rx 8); a9=$(rx 9); t0=$(cut -d' ' -f1 /proc/uptime); sleep 5; b8=$(rx 8); b9=$(rx 9); t1=$(cut -d' ' -f1 /proc/uptime)
    ping -I warp$n -c 1 -W 1 1.1.1.1 >/dev/null 2>&1;     awk -v t="$(date +%T)" -v m=$m -v a="$a8" -v b="$b8" -v c="$a9" -v d="$b9" -v s="$t0" -v e="$t1" 'BEGIN{x=(b-a)*8/(e-s)/1e6;y=(d-c)*8/(e-s)/1e6;printf "%s|%s|warp9 %.2f|warp8 %.2f|сумма %.2f Мбит/с\n",t,m,y,x,x+y}'
    down; sleep 1
}
echo "=== $(date '+%d.%m %T') $(sed -n 's/^net_label=//p' $M/status) $EP"
r=0; while [ $r -lt ${1:-2} ]; do
    N8=; N9=; EP8=162.159.195.1:4500; EP9=162.159.192.1:1701; one cap2_raznye $CAP 8 9
    N8=$FREE; N9=$CAP; one cap9_free8 - 8 9
    N8=; N9=; EP9=162.159.192.1:1701; one sip sip_pair 9
r=$((r+1)); done
