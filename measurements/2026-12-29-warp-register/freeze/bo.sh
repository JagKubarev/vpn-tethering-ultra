cd /data/local/tmp/un; W=$(sed -n "s/^wan=//p" /data/adb/modules/vpn-to-hotspot-usb/status); X="iptables -w 5 -t mangle"; R="INPUT -i $W -p tcp --sport 443 --dport 41000:44999 -j DROP"; trap "$X -D $R 2>/dev/null" EXIT
cp tgB tg
for S in 0.8 1.5; do rm -f oC; LOSS=0 sh un8.sh args /data/local/tmp/un/oC 5 & p=$!; sleep 2
while kill -0 $p 2>/dev/null; do $X -I $R; sleep $S; $X -D $R; sleep 1.5; done
echo "=== пропажа связи на $S с каждые ~1,5 с"; grep "дорожка" oC; grep -v '^#' oC | sed -E "s/\|.*\|(.)\/3.*/ \1/" | sort | uniq -c; done
