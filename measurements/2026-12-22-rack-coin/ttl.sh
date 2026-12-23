"/c/Program Files/Wireshark/tshark.exe" -r "$(cygpath -w $1)" -o tcp.desegment_tcp_streams:FALSE -Y tcp -T fields -e tcp.stream -e frame.time_relative -e ip.src -e ip.ttl -e ip.id -e tcp.flags.str -e tcp.seq -e tcp.len 2>/dev/null > ${1%.pcap}.ttl
python -I -X utf8 $(dirname $0)/ttl.py ${1%.pcap}.ttl
