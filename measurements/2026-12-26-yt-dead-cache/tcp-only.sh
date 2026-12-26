N=188.234.130.0/24; I="iptables -w 3"
trap '$I -D OUTPUT -d $N -p udp -j REJECT; rm -f /data/local/tmp/tc.sh /data/local/tmp/live.sh' EXIT; trap 'exit 1' INT TERM HUP
$I -I OUTPUT 1 -d $N -p udp -j REJECT || exit 1
sh /data/local/tmp/live.sh x https://www.youtube.com/shorts 50 11
$I -L OUTPUT -v -x -n | grep -F $N | awk '{print "QUIC к кэшу отбито:", $1}'
