# nm.sh НОМЕР_ТУННЕЛЯ ФАЙЛ_ИМЁН — свой AWG-туннель к WARP с каждым именем в I1: проходит ли и скорость (окно 3 с)
N=$1; . /data/local/tmp/wln/lib.sh; V=/data/local/tmp/wln/v$N; mkdir -p $V; chmod 700 $V; C=$M/bin/curl; VG=$M/bin/vtgid-arm64
trap 'down $N; rm -rf $V; exit 0' INT TERM HUP EXIT
while read -r n; do
  t0=$(cut -d' ' -f1 /proc/uptime); h=да; up $N $n || h=НЕТ; hs=$(cut -d' ' -f1 /proc/uptime); s=-
  if [ $h = да ]; then
    $VG 3999 -c "$C -s -o /dev/null -m 5 -w '%{http_code}' --interface warp$N 'https://speed.cloudflare.com/__down?bytes=8000000'" </dev/null > $V/code 2>&1 & J=$!
    sleep 1.5; a=$(rx $N); u=$(cut -d' ' -f1 /proc/uptime); sleep 2.5; b=$(rx $N); w=$(cut -d' ' -f1 /proc/uptime); wait $J
    s=$(awk -v a=$a -v b=$b -v u=$u -v w=$w 'BEGIN{printf "%.1f",(b-a)*8/(w-u)/1e6}')
  fi
  echo "$(date +%T)|$N|$n|$h|$(awk -v a=$t0 -v b=$hs 'BEGIN{printf "%.1f",b-a}')|$s|$(cat $V/code 2>/dev/null)"; down $N
done < $2
