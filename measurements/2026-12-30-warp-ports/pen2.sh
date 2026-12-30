cd /data/local/tmp/un/wp; sed '/^echo "## до/,$d' pen.sh > lib.sh; . ./lib.sh; MQ=1701,443,8443,4443,4500,500,8095
b2() { n=0; while read h; do n=$((n+1)); for g in 3998 3999; do $V $g -c "curl -s -k -m 2 --resolve $h:443:104.$((16+RANDOM%4)).$((RANDOM%250)).$((1+RANDOM%250)) -o /dev/null -w '%{http_code}\n' https://$h/" </dev/null >> cd.$g & done; [ $((n % 40)) = 0 ] && wait; done < hosts.txt; wait; }
rm -f cd.*; $V 3998 -c "$P line.py $W 162.159.198.2 60 ap.bin $MQ" > c1 2>&1 & L=$!
sleep 8; for i in 1 2 3; do echo "пачка $(date +%T)"; b2 & b=$!; wait $b; for g in 3998 3999; do echo " gid $g открылось: $(grep -vc 000 cd.$g) из $(wc -l < cd.$g)"; rm -f cd.$g; done; done; echo "конец $(date +%T)"; wait $L; cat c1; grep -E '^(warp|opera)=' $M/status
for h in discord.com www.cloudflare.com medium.com; do $V 3999 -c "curl -s -k -m 5 -o /dev/null -w '$h %{http_code} %{time_appconnect}\n' https://$h/"; done
