# cl.sh base|clean|tcp — пакеты к кэшу 188.234.130.0/24 мимо всего модуля; правила снимаются сами
N=188.234.130.0/24; I="iptables -w 3"; X=$1
rul() { for c in VPN_ZAPRET VPN_QUIC_FAKE OUTPUT; do $I -t mangle $1 $c $2 -d $N -j ACCEPT; done; $I -t mangle $1 VPN_ZAPRET_IN $2 -s $N -j ACCEPT; [ "$X" = tcp ] && $I $1 OUTPUT $2 -d $N -p udp -j REJECT; }
d() { rul -D 2>/dev/null; }; trap d EXIT; trap 'exit 1' INT TERM HUP
[ "$X" = base ] || rul -I 1
sh /data/local/tmp/live.sh x https://www.youtube.com/shorts 42 10
[ "$X" = base ] || { for c in VPN_ZAPRET VPN_QUIC_FAKE OUTPUT VPN_ZAPRET_IN; do echo "$c: $($I -t mangle -L $c -v -x -n | grep -F "$N" | awk '{printf "мимо %s пак.; ", $1}')"; done; }
rm -rf /data/local/tmp/lv_$X; cp -r /data/local/tmp/lv /data/local/tmp/lv_$X
