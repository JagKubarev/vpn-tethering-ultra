#!/system/bin/sh
# okill.sh СЕКУНД kill|watch — проба: «быстрый запуск» на кэш оператора (сеть N) остался без ответа — закрыть сокет YouTube раньше 4 с.
# Признак по conntrack: клиент отправил ≥7 КБ, потом обе стороны молчат 1 с. Рвёт и просто затихшие соединения — цена: новое рукопожатие.
# Первый вариант (18:30, 18:57) искал тишину сразу за пачкой и пропускал запросы, рядом с которыми грузилось видео
N=${N:-188.170.166.}; CT=/data/adb/modules/vpn-to-hotspot-usb/bin/conntrack-arm64; O=/data/local/tmp/okill.log; : > $O
E=$(( $(date +%s) + $1 )); m=$2
while [ "$(date +%s)" -lt $E ]; do echo "T $(date +%s.%N | cut -c1-14)"; for p in udp tcp; do $CT -L -p $p --dport 443 2>/dev/null | grep -F "dst=$N" | sed "s/^/$p /"; done; sleep 0.12; done | awk -v m="$m" -v O="$O" '
$1 == "T" { t = $2; next }
{ s = d = ""; nb = 0; for (i = 1; i <= NF; i++) { split($i, a, "="); if (a[1] == "sport" && s == "") s = a[2]; if (a[1] == "dst" && d == "") d = a[2]; if (a[1] == "bytes") b[++nb] = a[2] }
  k = $1 " " d " " s; o = b[1] + 0; r = b[2] + 0
  if (!(k in lo)) { u[k] = o < 60000 ? o : 0; la[k] = t; lo[k] = o; lr[k] = r; next }
  u[k] += o - lo[k]; if (o - lo[k] > 100 || r - lr[k] > 100) la[k] = t; lo[k] = o; lr[k] = r
  if (u[k] >= 7000 && t - la[k] >= 1.0) { c = "ss -K -" ($1 == "udp" ? "u" : "t") "nH dst " d " dport = :443 sport = :" s; z = ""
    if (m == "kill") { while ((c | getline x) > 0) if (x ~ /443/) z = "закрыт"; close(c) }
    print t, m, k, "отправлено", u[k], "тишина", t - la[k], z >> O; fflush(O); u[k] = 0 } }'
