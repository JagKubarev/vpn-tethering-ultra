# gw.sh — волна Google: через модуль (3999, как у приложений) по 3 раза на имя, HTTP код/время; рядом контроль
M=/data/adb/modules/vpn-to-hotspot-usb; date +%T
t() { r=$($M/bin/vtgid-arm64 3999 -c "curl -4 -sk -o /dev/null -m 6 -w '%{http_code} tls=%{time_appconnect} %{time_total} %{remote_ip}' https://$1" </dev/null); echo "$1 | $r"; }
for k in 1 2; do for h in www.google.com/generate_204 www.youtube.com/generate_204 youtubei.googleapis.com/generate_204 www.googleapis.com/generate_204 i.ytimg.com/generate_204 play.googleapis.com/generate_204 redirector.googlevideo.com/generate_204 ya.ru/ discord.com/; do t $h & done; wait; done | sort
grep -E "волн|молчит|Google" /data/local/tmp/vpn_tether.log | tail -8 | cut -c1-200
grep -E "^(net_key|warp|warp_ct_fx|zwave|zapret2_strategy)=" $M/status | tr '\n' ' '
