# uby.sh СКОЛЬКО — смена выхода, короткая проба (ub.q), незнакомая картина — полный список. Итоги: q.N, f.N, журнал uby.log
cd /data/local/tmp; M=/data/adb/modules/vpn-to-hotspot-usb; n=1; export BIG=1
net() { $M/bin/vtgid-arm64 3998 -c "curl -s -m 6 'http://ip-api.com/line/?fields=query,as'" | tr '\n' ' '; }
sig() { awk -F'|' 'NR==FNR { q[++k]=$1; next } /^#/ { next } { split($0,p," "); v=p[2]+p[3]+p[4]+p[5]+p[6]; if (p[1]=="@") { t+=v; c++ } else { r[p[1]]=v; h[p[1]]=1 } }
 function d(x) { return x>=7?"1":(x<=3?"0":"?") } END { o=c?d(t/c):"?"; for (i=1;i<=k;i++) o=o (h[q[i]]?d(r[q[i]]):"?"); print o }' ub.q $1; }
known() { awk -v s="$1" '{ if (length($1)!=length(s)) next; b=0; q=0; for (i=1;i<=length(s);i++) { a=substr(s,i,1); c=substr($1,i,1); if (a=="?") q++; if (a!=c && a!="?" && c!="?") b=1 } if (!b && q<=2) f=1 } END { exit !f }' uby.sig; }
while [ $n -le $1 ]; do
 sh $M/webctl.sh net-renew >/dev/null 2>&1
 i=0; e=""; while [ $i -lt 30 ]; do sleep 2; e=$(net); case "$e" in *[0-9].[0-9]*) break;; esac; i=$((i+1)); done; echo "$e" > ub.exit; sleep 6
 rm -f q.$n f.$n; sh ubg2.sh ub.q q.$n 2>/dev/null; s=$(sig q.$n); m=знаком
 if ! known "$s"; then sleep 5; rm -f q2; sh ubg2.sh ub.q q2 2>/dev/null; s2=$(sig q2); cat q2 >> q.$n
  if known "$s2"; then m="со второй пробы $s2"; else m="НОВЫЙ $s2 — полный"; sh ubg2.sh ub.all2 f.$n 2>/dev/null; echo "$s2" >> uby.sig; [ "$s" = "$s2" ] || echo "$s" >> uby.sig; fi; fi
 echo "$(date +%T) $n $e $s $m" >> uby.log; n=$((n+1)); done
echo ВСЁ >> uby.log
