# trio.sh ПРОХОД — один вариант сразу по трём дорожкам (30 соединений с подделками разом) и голая рядом: 10 кругов, перед каждым 20 с тишины
U=/data/local/tmp/un; N="П2 STUN google П3"; [ "$1" = 2 ] && N="П3 google STUN П2"; rm -f $U/ot$1
for n in $N; do { grep '^без|' $U/lp; for k in a b c; do grep "^$n|" $U/lp | sed "s/^$n|/$n-$k|/"; done; } > $U/lx; rm -f $U/ox; echo 0 > $U/port; sleep 20; echo "# $(date +%T) $n" >> $U/ot$1; sh $U/un.sh $U/lx $U/ox 10; grep -v '^#' $U/ox >> $U/ot$1; done; echo "# ВСЁ" >> $U/ot$1
