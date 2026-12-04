#!/system/bin/sh
# Стенд 04.12: имитация белых списков и мёртвого TCP только для проверок модуля (CHECK_GID 3994) и dnsproxy
# (root + 3999). Приложения, раздача, WARP (warp0/warp1), usque (uid 1000) — не трогаем.
# -o в filter OUTPUT — интерфейс до перемаршрутизации по метке из mangle: пакеты с меткой WARP (0x20000000) уходят в
# туннель, их не трогаем (04.12: без этого стенд отбивал и DoH через WARP)
# A — белый список: TCP через WAN отбит, кроме Яндекса 77.88.55.242; B — отбит весь; C — правила сняты.
M=/data/adb/modules/vpn-to-hotspot-usb
ST=$M/status
LOG=/data/local/tmp/vpn_tether.log
D=/data/local/tmp/vtsim
O=$D/run.log
C=VTSIM
W=$(grep '^wan=' $ST | cut -d= -f2)
TA=${TA:-360}; TB=${TB:-300}; TC=${TC:-240}

rules_up() {   # wl | dead
    for t in iptables ip6tables; do
        $t -w -N $C 2>/dev/null; $t -w -F $C
    done
    [ "$1" = wl ] && iptables -w -A $C -o "$W" -p tcp -d 77.88.55.242 -m owner --uid-owner 0 --gid-owner 3994 -j RETURN
    iptables -w -A $C -o "$W" -p tcp -m owner --uid-owner 0 --gid-owner 3994 -m mark ! --mark 0x20000000/0x20000000 -j REJECT --reject-with tcp-reset
    for t in iptables ip6tables; do
        $t -w -A $C -o "$W" -p tcp -m owner --uid-owner 0 --gid-owner 3999 -m mark ! --mark 0x20000000/0x20000000 -j REJECT --reject-with tcp-reset
        $t -w -A $C -o "$W" -p udp --dport 443 -m owner --uid-owner 0 --gid-owner 3999 -j REJECT
        $t -w -C OUTPUT -j $C 2>/dev/null || $t -w -I OUTPUT 1 -j $C
    done
}
rules_down() {
    for t in iptables ip6tables; do
        while $t -w -D OUTPUT -j $C 2>/dev/null; do :; done
        $t -w -F $C 2>/dev/null; $t -w -X $C 2>/dev/null
    done
}
snap() {
    echo "$(date +%T) [$1] $(grep -E '^(warp|warp_td|warp_td_why|warp_wl_seen|zapret|dns_degraded|dns_upstream|dns_geo|opera|wan)=' $ST | tr '\n' ' ') rej=$(iptables -w -L $C -v -n 2>/dev/null | awk '/REJECT/ {s+=$1} END {print s+0}')" >> $O
}
phase() {   # имя секунд
    local n=0
    echo "$(date +%T) === фаза $1 ($2 с) ===" >> $O
    while [ $n -lt $2 ]; do snap "$1"; sleep 10; n=$((n + 10)); done
}

trap 'rules_down; echo "$(date +%T) правила сняты (trap)" >> $O' EXIT INT TERM HUP
mkdir -p $D; : > $O
L0=$(wc -c < $LOG)
echo "$(date +%T) старт, wan=$W, журнал с байта $L0" >> $O
[ -n "$W" ] || { echo "нет wan" >> $O; exit 1; }
snap до
rules_up wl;   phase A-белый-список $TA
rules_up dead; phase B-TCP-мёртв $TB
rules_down;    phase C-правила-сняты $TC
L1=$(wc -c < $LOG)
if [ "$L1" -ge "$L0" ]; then tail -c +$((L0 + 1)) $LOG > $D/daemon.log
else { tail -c +$((L0 + 1)) $LOG.prev; cat $LOG; } > $D/daemon.log; fi
echo "$(date +%T) готово" >> $O
