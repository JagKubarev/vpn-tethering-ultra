# ждёт волну, листает Facebook свайпами (только когда он на экране), пишет байты и снимки
cd /data/local/tmp; L=fbscroll.log; D=/data/local/tmp/fbshots; mkdir -p $D; chmod 700 $D
say() { echo "$(date +%T) $*" >> $L; }
wave() { grep -E "ВОЛНА (НАЧАЛО|КОНЕЦ)" swap.log | tail -1 | grep -q НАЧАЛО; }
front() { dumpsys window 2>/dev/null | grep mCurrentFocus | grep -q com.facebook.katana; }
rx() { ss -tnie 2>/dev/null | awk '/uid:10617/{u=1; next} u{u=0; for(i=1;i<=NF;i++)if($i~/^bytes_received:/)s+=substr($i,16)} END{printf "%d\n",s/1024}'; }
: > $L; say "жду волну"; t=$(date +%s); e=$((t+1500))
while ! wave; do [ $(date +%s) -ge $e ] && { say "ГОТОВО: волны не было"; exit; }; sleep 2; done
say "волна, на экране Facebook: $(front && echo да || echo нет)"; n=0; t=$(date +%s)
while wave && [ $(($(date +%s)-t)) -lt 420 ]; do
  if front; then
    n=$((n+1)); input swipe 540 1700 540 600 250; sleep 4; front && screencap -p $D/$n.png
    say "свайп $n, принято КБ $(rx)"
  else say "Facebook не на экране, не трогаю"; fi
  sleep 3
done
say "ГОТОВО: свайпов $n"
