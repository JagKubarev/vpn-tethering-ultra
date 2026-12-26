#!/system/bin/sh
# В волну раз в 2 с: соединения Facebook и Instagram к сетям Meta, где есть неподтверждённые данные, минимум 3 повтора подряд и ответа нет дольше 6 с, — рвать (ss -K),
# приложение откроет новое, а оно пойдёт через порты запаса. Моложе 6 с и молчащие без данных не трогаем. stuck.sh СЕК; журнал stuck.log
cd /data/local/tmp; e=$(($(date +%s)+$1))
U="$(pm list packages -U | sed -n -E 's/^package:com\.(facebook\.katana|instagram\.android) uid:([0-9]+).*/\2/p' | tr '\n' ' ')"
last() { grep -E "ВОЛНА (НАЧАЛО|КОНЕЦ)" swap.log | tail -1 | grep -c НАЧАЛО; }
scan() { ss -tnie state established 2>/dev/null | awk -v U="$U" 'BEGIN{n=split(U,u," "); for(i=1;i<=n;i++)ok["uid:" u[i]]=1} /^[0-9]/{h=$0; next}
 {split(h,a," "); if(a[4] !~ /^(57\.14[1-7]|157\.240|31\.13)\./)next; m=split(h,w," "); g=0; for(i=1;i<=m;i++)if(w[i] in ok)g=1; if(!g)next
  un=bo=lr=br=0; for(i=1;i<=NF;i++){split($i,q,":"); if(q[1]=="unacked")un=q[2]; if(q[1]=="backoff")bo=q[2]; if(q[1]=="lastack")lr=q[2]; if(q[1]=="bytes_received")br=q[2]}
  if(un>0&&bo>=3&&lr>6000){k=split(a[3],s,":"); print a[4], s[k], "молчит_мс", lr, "повторов", bo, "принято", br+0}}'; }
[ "$2" = показать ] && { echo "uid: $U"; scan; exit; }
while [ $(date +%s) -lt $e ]; do [ "$(last)" = 1 ] || { sleep 1; continue; }
 scan | while read d p r; do ss -K -tn dst "${d%:*}" dport = :443 sport = ":$p" >/dev/null 2>&1; x=$(ss -tn sport = ":$p" dst "${d%:*}" | grep -c ESTAB); echo "$(date +%T) $d порт $p $r — $([ "$x" = 0 ] && echo порвано || echo НЕ_порвано)"; done; sleep 2; done
