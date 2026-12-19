#!/system/bin/sh
# Ссылки на стойки 18.12: для каждого ролика — узлы из mn, имя rrN---узел, адрес через dns.google; в списке малого окна?
[ "$(id -u)" = 0 ] || exit 1
D=/data/local/tmp/gzf; mkdir -p $D; umask 077; T=/data/data/com.termux/files
R=$(iptables-save -t mangle | awk '$2 == "VPN_YT_RAMP" { for (i = 3; i <= NF; i++) if ($i == "-d") print $(i + 1) }')
inr() { echo "$R" | awk -v ip="$1" 'function n(a, o){ split(a, o, "."); return ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4] }
    { split($0, c, "/"); b = n(c[1]); s = 2 ^ (32 - c[2]); x = n(ip); if (x >= b && x < b + s) { print "в списке"; exit } }'; }
for id in "$@"; do
  for f in 397 398 396; do
    PREFIX=$T/usr HOME=$T/home TMPDIR=$T/usr/tmp PATH=$T/usr/bin:$T/usr/bin/applets LD_LIBRARY_PATH=$T/usr/lib LANG=en_US.UTF-8 timeout 60 "$T/usr/bin/yt-dlp" --ignore-config --no-cache-dir --no-warnings --retries 1 --extractor-retries 1 -f $f -g "https://www.youtube.com/watch?v=$id" > $D/u_$id 2>/dev/null && break
  done
  u=$(cat $D/u_$id); h=${u#https://}; h=${h%%/*}; rr=${h%%---*}
  mn=$(echo "$u" | grep -oE 'mn=[^&]+' | cut -d= -f2 | sed 's/%2C/ /g')
  for node in $mn; do
    nh=$rr---$node.googlevideo.com
    ip=$(curl -s -m 6 -H accept:application/dns-json "https://dns.google/resolve?name=$nh&type=A" | grep -oE '"data": ?"[0-9.]+"' | grep -oE '[0-9.]+' | tail -1)
    echo "$id $f $nh $ip $(inr $ip)"
    [ -n "$ip" ] && echo "https://$nh${u#https://$h}" > $D/url_$ip
  done
done
