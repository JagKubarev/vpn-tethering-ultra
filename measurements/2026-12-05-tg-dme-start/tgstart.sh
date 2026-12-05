# снимки соединений Telegram (uid 10348) после перезапуска; вывод -> $OUT
U=10348; P=org.telegram.messenger.web
OUT=/data/local/tmp/vtsim/tgstart-$(date +%H%M%S)${1:+-$1}.txt; N=${2:-80}
tg4() { iptables -nvxL VPN_WARP_TG4 2>/dev/null | awk 'NR>2{s+=$1} END{print s+0}'; }
v6() { ip6tables -nvxL VPN_WARP_V6 2>/dev/null | awk -v u=$U 'NR>2 && $0 ~ "UID match "u"$" && $3=="RETURN"{s+=$1} END{print s+0}'; }
v6rst() { ip6tables -nvxL VPN_WARP_V6 2>/dev/null | awk -v u=$U 'NR>2 && /REJECT/ && /multiport/ && $0 ~ "UID match "u" "{s+=$1} END{print s+0}'; }
ui() { uiautomator dump $DIR/ui.xml >/dev/null 2>&1; grep -oE 'content-desc="(Telegram|Соединение[^"]*|Обновление[^"]*|Ожидание сети[^"]*|Подключение[^"]*)"' $DIR/ui.xml | head -1 | sed 's/content-desc=//'; }
DIR=/data/local/tmp/vtsim
{
echo "== $(date +%T) старт; WARP: $(grep -oE 'площадка [A-Z]+' /data/local/tmp/vpn_tether.log | tail -1)"
[ "$1" = warm ] || { am force-stop $P; sleep 1; }
T0=$(date +%s); L0=$(wc -l < /data/local/tmp/vpn_tether.log)
[ "$1" = warm ] || monkey -p $P -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
i=0; while [ $i -lt $N ]; do
  t=$(( $(date +%s) - T0 ))
  awk -v s="$L0" 'NR>s' /data/local/tmp/vpn_tether.log | grep -E "WARP|Telegram|Сеть|Network" | cut -c1-170 | sed "s/^/   LOG /"; L0=$(wc -l < /data/local/tmp/vpn_tether.log)
  echo "-- +${t}s tg4rej=$(tg4) v6pk=$(v6) v6rst=$(v6rst) ui=$(ui)"
  ss -tnie 2>/dev/null | grep -A1 "uid:$U " | grep -v '^--' | paste - - | awk '
   { st=$1; d=$5; br=0; for(k=1;k<=NF;k++) if($k~/^bytes_received:/){split($k,a,":"); br=a[2]}
     fam=(d ~ /^\[[0-9a-f]+:/ && d !~ /ffff/)?"v6":"v4"; key=st" "d; n[key]++; b[key]+=br; tot[fam]+=br }
   END { for(k in n) printf "   %s x%d rcv=%d\n", k, n[k], b[k]; printf "   итого rcv v4=%d v6=%d\n", tot["v4"], tot["v6"] }' | sort
  i=$((i+1)); sleep 1
done
echo "== $(date +%T) конец"
} > $OUT 2>&1
echo $OUT
