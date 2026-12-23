# pc.sh файл.pcap — tshark (заголовки) → pc.py
"/c/Program Files/Wireshark/tshark.exe" -r "$(cygpath -w $1)" -o tcp.desegment_tcp_streams:FALSE -Y tcp -T fields -e tcp.stream -e frame.time_relative -e ip.src -e tcp.srcport -e tcp.len -e tcp.seq -e tcp.ack -e tcp.window_size -e tcp.options.sack_le 2>/dev/null > ${1%.pcap}.tsv
python -I -X utf8 $(dirname $0)/pc.py ${1%.pcap}.tsv
