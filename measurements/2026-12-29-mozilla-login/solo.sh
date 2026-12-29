# solo.sh ПРОХОД — каждый вариант один (рядом только голая дорожка): 10 кругов по 10 соединений, перед каждым 15 с тишины. Порядок: 1 — прямой, 2 — обратный
U=/data/local/tmp/un; N=$(tail -n +2 $U/lp | cut -d'|' -f1); [ "$1" = 2 ] && N=$(for n in $N; do echo "$n"; done | tac 2>/dev/null || for n in $N; do echo "$n"; done | sed '1!G;h;$!d')
rm -f $U/op$1; for n in $N; do { grep '^без|' $U/lp; grep "^$n|" $U/lp; } > $U/lx; rm -f $U/ox; echo 0 > $U/port; sleep 15; echo "# $(date +%T) $n" >> $U/op$1; sh $U/un.sh $U/lx $U/ox 10; grep -v '^#' $U/ox >> $U/op$1; done; echo "# ВСЁ" >> $U/op$1
