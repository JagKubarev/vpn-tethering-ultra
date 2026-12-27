cd /data/local/tmp/vtmig; o=""; ok=0; bad=0
for i in $(seq 1 45); do t=$(curl -s -k -m 8 -x socks5h://127.0.0.1:19013 https://1.1.1.1/cdn-cgi/trace | awk -F= '/^(colo|loc)=/{printf "%s ",$2}'); [ -n "$t" ] && ok=$((ok+1)) || bad=$((bad+1)); [ "$t" = "$o" ] || { echo "$(date +%T) $t"; o="$t"; }; [ $i = 25 ] && sleep 180; sleep 20; done
echo "ответов $ok, без ответа $bad; подключений: $(grep -c 'Connected to MASQUE' DE/uq.log)"; tail -1 DE/mig.log
