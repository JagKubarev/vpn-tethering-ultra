M=/data/adb/modules/vpn-to-hotspot-usb; T=/data/local/tmp/vtmf; cd $T
cp $M/bin/usque* . 2>/dev/null; for u in usque*; do case $u in *LIC*|*SOURCE*) rm -f $u ;; *) mv $u uqmig ;; esac; done; cp $M/bin/vtfox-arm64 vtfmig; chmod 755 *mig; chmod 644 g.bin; chmod 755 $T
ext() { $M/bin/vtgid-arm64 3991 -c "curl -s -k -m 5 https://1.1.1.1/cdn-cgi/trace" | sed -n 's/^ip=//p'; }
d() { sh f.sh - $1 1 direct </dev/null 2>/dev/null | grep -q "после МОЛЧИТ" && echo МОЛЧИТ || echo ок; }
end=$(( $(date +%s) + 1080 )); n=0
while [ $(date +%s) -lt $end ]; do
  n=$((n+1)); a=$(ext); [ -n "$a" ] || { sleep 4; a=$(ext); }
  p=$(d 8443); l="$(date +%T) #$n ${a:-?} 8443=$p"
  if [ $p = МОЛЧИТ ] && [ -n "$a" ]; then
    q=$(d 443); o=$(d 1701); l="$l 443=$q 1701=$o"
    if [ $o = ок ]; then echo "$l — БЛОК"
      j=0; while [ $j -lt 8 ]; do j=$((j+1)); for x in "DE 8443 0" "DE 8443 1" "JP 8443 1" "JP 8443 0"; do set -- $x; sh f.sh $1 $2 $((j%8+2)) $3 </dev/null 2>/dev/null; done; [ $((j%3)) = 0 ] && echo "контроль 8443=$(d 8443) 1701=$(d 1701) адрес $(ext)"; done
      echo КОНЕЦ; exit; fi
  fi
  echo "$l"; r=$(sh $M/webctl.sh net-renew </dev/null 2>&1 | tail -1); case "$r" in ERR*) echo "$r" ;; esac; sleep 3
done; echo "КОНЕЦ, блок не встретился"
