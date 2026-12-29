M=/data/adb/modules/vpn-to-hotspot-usb; V=$(ls $M/bin/vtgid-*|head -1); PATH=$PATH:$M/bin
at() { for h in accounts.firefox.com api.accounts.firefox.com vpn.mozilla.org cdn.accounts.firefox.com; do ( r=""; i=0; while [ $i -lt 5 ]; do x=$($V 3999 -c "curl -s -k -m 6 --resolve $h:443:77.111.247.19 -o /dev/null -w '%{http_code}/%{time_total}' https://$h/"); r="$r $x"; i=$((i+1)); done; echo "$1 закрытый IP, $h:$r" ) & done; wait; }
[ "$2" = ip ] && at до
mkdir -p /data/adb/vtbk-1228h/fxlogin; cp -p $M/lib/zapret.sh /data/adb/vtbk-1228h/fxlogin/; cat /data/local/tmp/z.new > $M/lib/zapret.sh; rm -f /data/local/tmp/z.new
sh $M/webctl.sh restart; i=0; while [ $i -lt 40 ]; do sleep 1; grep -q '^zapret=on' $M/status && cat /proc/$(pgrep -f 'qnum=20[0]')/cmdline 2>/dev/null | tr '\0' ' ' | grep -q 'domains=vpn.mozilla.org,accounts' && break; i=$((i+1)); done; echo "профиль на месте через $i с"; sleep 2
[ "$2" = ip ] && at после
for h in accounts.firefox.com api.accounts.firefox.com oauth.accounts.firefox.com profile.accounts.firefox.com cdn.accounts.firefox.com vpn.mozilla.org firefox.settings.services.mozilla.com; do ( r=""; for k in 1 2 3 4; do r="$r $($V 3999 -c "curl -s -k -m 7 -o /dev/null -w '%{http_code}/%{time_total}' https://$h/")"; done; echo "обычный: $h$r" ) & done; wait
grep -E "^(state|zapret|opera)[a-z_]*=" $M/status | head -5
