# live.sh one|both — рабочий dnsproxy :5354 при закрытых адресах Google (мимо стенда), 30 запросов
R1="-d 8.8.4.4 -p tcp --dport 443 -j DROP"; R2="-d 8.8.8.8 -p tcp --dport 443 -j DROP"
trap 'iptables -D OUTPUT $R1; [ "$M" = both ] && iptables -D OUTPUT $R2' EXIT; trap 'exit 1' INT TERM HUP; M=$1
iptables -I OUTPUT $R1; [ "$M" = both ] && iptables -I OUTPUT $R2
date +%T; sleep $2
