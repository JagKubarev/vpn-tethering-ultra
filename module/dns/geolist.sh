#!/system/bin/sh
# ============================================================================
# Гео-список с сайта zapret.moe (24.12): новые сервисы — к списку модуля (dns/geo.txt), не дожидаясь обновления модуля.
# Раз в сутки зовёт демон (dns_geo_auto_check), по кнопке — WebUI (webctl geolist-update).
#   geolist.sh update   скачать, проверить, записать -> «OK добавлено всего|новых|сервисов» или «ERR почему»
#   geolist.sh map "АДРЕСА"    разложить сервисы по гео-DoH: у кого для сервиса есть прокси -> «OK разложено|всего»
#   geolist.sh redo "АДРЕСА" АДРЕС [СЕРВИС]   сервисы этого гео-DoH (или один сервис) — на другие
#   geolist.sh daily "АДРЕСА" 0|1   раз в сутки: update (если 1) и map
#   geolist.sh build КАТАЛОГ   то же, что update, из уже скачанных services.json, svc.json, reach.json (для проверки)
#
# Сайту скрипт не доверяет: сайт чужой, а имя из списка уходит к чужому прокси. Поэтому:
#  - список модуля только дополняется, сайт из него ничего не убирает: 24.12 у них Gemini «требует капчу», и слепая
#    замена выкинула бы 49 имён Google, хотя через другие гео-DoH он открывается;
#  - новые имена — только у сервисов, которые их прокси сейчас открывает (open); добавленное раньше остаётся, пока
#    сервис есть в их списке;
#  - российские зоны, YouTube, входы и магазин Google, банки, мессенджеры, GitHub и слишком общие имена не берём никогда (DENY);
#  - список скачался не весь или резко усох — остаётся прежний файл.
# Строки файла: «# когда|сервисов|имён|источник», «# doh адрес» (какой DoH советует сайт), дальше имена.
# ============================================================================
MODDIR="${0%/*}/.."
PATH="$PATH:$MODDIR/bin"; export PATH
OUT="${VT_GEO_AUTO:-/data/adb/vpn_tether_geo_auto.txt}"
BASE="$MODDIR/dns/geo.txt"
T=/data/local/tmp/vpn_tether_geolist
LOCK="$T.pid"
# Android 8 — без awk, в 9 он падает на «!»: тогда awk из busybox, как в webctl.sh
BB=/data/adb/ksu/bin/busybox
[ -x "$BB" ] || BB=/data/adb/magisk/busybox
[ -x "$BB" ] || BB=/data/adb/ap/bin/busybox
( echo x | awk '!/y/' ) >/dev/null 2>&1 || awk() { "$BB" awk "$@"; }

# имя и всё под ним
DENY="ru su by xn--p1ai youtube.com youtu.be youtube-nocookie.com googlevideo.com ytimg.com ggpht.com youtubei.googleapis.com youtube.googleapis.com
gvt1.com gvt2.com gstatic.com googleusercontent.com accounts.google.com play.google.com mail.google.com play.googleapis.com
oauth2.googleapis.com www.googleapis.com android.com android.clients.google.com android.googleapis.com pki.goog dns.google
telegram.org t.me telegram.me whatsapp.com whatsapp.net signal.org github.com githubusercontent.com apple.com icloud.com
paypal.com sberbank.com tinkoff.com alfabank.com vtb.com vk.com yandex.com yandex.net login.microsoftonline.com login.live.com
cloudflare-dns.com letsencrypt.org digicert.com globalsign.com mozilla.org"
# только само имя: под ним слишком много чужого (поддомены — можно)
BROAD="google.com googleapis.com clients6.google.com microsoft.com live.com office.com windows.net azure.com azureedge.net amazon.com
amazonaws.com cloudfront.net cloudflare.com cloudflare.net akamai.net akamaized.net akamaihd.net edgekey.net edgesuite.net
fastly.net fastlylb.net jsdelivr.net unpkg.com vercel.app netlify.app pages.dev workers.dev web.app firebaseapp.com github.io
b-cdn.net cdn77.org facebook.com instagram.com"

# одной строкой: awk Android 10+ не принимает перенос строки в -v (13T, 24.12)
DENY=$(echo $DENY); BROAD=$(echo $BROAD)

fail() { echo "ERR $1"; exit 1; }

build() {   # build КАТАЛОГ источник
    local d="$1" n
    for n in services.json svc.json; do [ -s "$d/$n" ] || fail "нет файла $n"; done
    # JSON без разборщика: каждый объект — с новой строки. svc.json: «"домен":» в конце строки, «"v":"open"» — в следующей
    tr '{' '\n' < "$d/svc.json" | awk '
        dom != "" && match($0, /^"v" *: *"[a-z_]+"/) { v = substr($0, RSTART, RLENGTH); gsub(/^"v" *: *"|"$/, "", v); print dom, v }
        { dom = ""; if (match($0, /"[a-z0-9.-]+" *: *$/)) { dom = substr($0, RSTART + 1); sub(/".*/, "", dom) } }' > "$d/state"
    : > "$d/prev"; [ -s "$OUT" ] && grep -v '^#' "$OUT" > "$d/prev"
    grep -v '^#' "$BASE" > "$d/base" || fail "нет списка модуля"
    tr '{' '\n' < "$d/services.json" | awk -v deny="$DENY" -v broad="$BROAD" -v sf="$d/state" -v bf="$d/base" -v pf="$d/prev" -v info="$d/info" '
        # имя или один из его родителей есть в наборе
        function under(n, set,   p, k, i, s) {
            k = split(n, p, "."); s = ""
            for (i = k; i >= 1; i--) { s = p[i] (s == "" ? "" : "." s); if (s in set) return 1 }
            return 0
        }
        function good(n,   p, k, i) {
            if (length(n) > 100 || n !~ /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/ || n !~ /\.[a-z][a-z0-9-]*[a-z0-9]$/) return 0
            if (under(n, D) || (n in B) || (n in UP)) return 0
            # co.uk, com.tr и подобные — зона, а не сайт
            k = split(n, p, "."); if (k == 2 && p[1] ~ /^(com?|org|net|gov|edu|ac|gob|or|ne)$/) return 0
            return 1
        }
        BEGIN {
            n = split(deny, a, " "); for (i = 1; i <= n; i++) if (a[i] != "") {
                D[a[i]] = 1; s = a[i]; while (sub(/^[^.]*\./, "", s)) UP[s] = 1   # и родители запрещённого
            }
            n = split(broad, a, " "); for (i = 1; i <= n; i++) B[a[i]] = 1
            while ((getline l < sf) > 0) { split(l, a, " "); if (!(a[1] in st)) st[a[1]] = a[2] }
            while ((getline l < bf) > 0) base[l] = 1
            while ((getline l < pf) > 0) prev[l] = 1
        }
        index($0, "\"hosts\"") {
            svc++; dom = ""
            if (match($0, /"domain" *: *"[^"]*"/)) { dom = substr($0, RSTART, RLENGTH); sub(/^"domain" *: *"/, "", dom); sub(/"$/, "", dom) }
            open = (st[dom] == "open"); if (dom in st) known++
            if (open) opened++
            l = substr($0, index($0, "\"hosts\"")); sub(/^[^[]*\[/, "", l)
            while (match(l, /\[[^]]*\]/)) {
                pr = substr(l, RSTART + 1, RLENGTH - 2); l = substr(l, RSTART + RLENGTH); hosts++
                k = split(pr, a, "\""); h = a[2]; r = (k >= 5 && a[4] != "") ? a[4] : h
                r = tolower(r); sub(/\.$/, "", r)
                if (!good(r)) { if (open && !under(r, base)) deniedn[r] = 1; continue }
                if (open || (r in prev)) { add[r] = 1; if (!(r in own)) own[r] = dom }
            }
        }
        END {
            for (r in add) if (!under(r, base)) {
                # покрыто своим же родителем из добавленных
                s = r; c = 0; while (sub(/^[^.]*\./, "", s)) if (s in add) { c = 1; break }
                if (!c) { print r; cnt++; if (!(r in prev)) fresh++; if (good(own[r])) sn[own[r]] = sn[own[r]] " " r }
            }
            for (r in sn) print "# svc " r sn[r]
            for (r in deniedn) dn = dn (dn == "" ? "" : " ") r
            printf "%d %d %d %d %d %d\n%s\n", svc, hosts, known, opened, cnt, fresh, dn > info
        }' | sort > "$d/add" || fail "не разобрал список"
    local svc hosts known opened cnt fresh old
    read -r svc hosts known opened cnt fresh < "$d/info" || fail "не разобрал список"
    # 24.12: 92 сервиса, 891 имя, состояние есть у всех, открыты 80
    [ "$svc" -ge 40 ] && [ "$hosts" -ge 300 ] || fail "список неполный: сервисов $svc, имён $hosts"
    [ "$known" -ge $((svc / 2)) ] && [ "$opened" -ge $((svc / 4)) ] || fail "нет состояния сервисов: известно $known, открыты $opened из $svc"
    old=$(sed -n '1s/^# [^|]*|\([0-9]*\)|.*/\1/p' "$OUT" 2>/dev/null)
    [ $((svc * 2)) -ge "${old:-0}" ] || fail "список резко усох: было сервисов $old, стало $svc"
    [ "$cnt" -le 400 ] || fail "слишком много новых имён: $cnt"
    # адрес DoH, который сайт советует сейчас; не вышло — прежний
    local doh
    doh=$(tr '{},' '\n\n\n' < "$d/reach.json" 2>/dev/null | awk '/"recommended"/ { f = 1 } f && /"doh"/ { sub(/^.*"doh" *: *"/, ""); sub(/".*/, ""); print; exit }' | \
        grep -E '^https://[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}/dns-query$')
    [ -n "$doh" ] || doh=$(sed -n 's/^# doh //p' "$OUT" 2>/dev/null)
    { echo "# $(date '+%Y-%m-%d %H:%M')|$svc|$cnt|$2"; [ -n "$doh" ] && echo "# doh $doh"; cat "$d/add"; } > "$OUT.new" && chmod 600 "$OUT.new" && mv -f "$OUT.new" "$OUT" || fail "не записал $OUT"
    echo "OK $cnt|$fresh|$svc"
    [ -n "$VT_GEO_VERBOSE" ] && sed -n '2s/^/не взяты: /p' "$d/info"
    return 0
}

start() {   # замок, curl и запуск от группы dnsproxy — общее для всего, что ходит в сеть
    local p
    G=3999   # G и VG — не local: asg зовут уже после start
    p=$(cat "$LOCK" 2>/dev/null)
    # номер из замка после перезагрузки мог достаться чужому процессу — смотрим, наш ли он
    [ -n "$p" ] && [ "$p" != $$ ] && grep -q geolist.sh "/proc/$p/cmdline" 2>/dev/null && fail "загрузка уже идёт"
    echo $$ > "$LOCK"
    trap 'rm -rf "$T.d" "$LOCK"' EXIT
    trap 'exit 1' INT TERM HUP
    C=$(command -v curl) || fail "нет curl"
    CA=/apex/com.android.conscrypt/cacerts; [ -d "$CA" ] || CA=/system/etc/security/cacerts
    # от группы dnsproxy — мимо HTTPS-фильтра AdGuard и через обход DoH, как geocheck
    VG="$MODDIR/bin/vtgid-arm"; case "$(uname -m)" in aarch64|arm64) VG="$MODDIR/bin/vtgid-arm64" ;; esac
    if su 0 -g $G -c true 2>/dev/null; then asg() { su 0 -g $G -c "$1" 2>/dev/null; }
    elif [ -x "$VG" ] && "$VG" $G -c true 2>/dev/null; then asg() { "$VG" $G -c "$1" 2>/dev/null; }
    else asg() { sh -c "$1" 2>/dev/null; }; fi
    rm -rf "$T.d"; mkdir -p "$T.d" || fail "нет места"
}

update() {
    local h hosts got="" f
    # один и тот же сайт под разными именами (списки отдают только dns.*); первым — тот, что сайт советовал в прошлый раз
    h=$(sed -n 's#^\# doh https://doh\.\([a-z0-9.-]*\)/dns-query$#dns.\1#p' "$OUT" 2>/dev/null)
    hosts="$h"; for f in dns.zapret.moe dns.osjcpjzipyb.click dns.fuckingspeedtest.com; do [ "$f" = "$h" ] || hosts="$hosts $f"; done
    for h in $hosts; do
        rm -f "$T.d"/*.json
        # поток — в файл здесь, а не curl -o: каталог root-а, а у группы прав может не быть
        for f in services.json svc.json; do asg "$C -sf -m 25 --max-filesize 2000000 --capath $CA https://$h/$f" > "$T.d/$f" || continue 2; done
        asg "$C -sf -m 15 --max-filesize 500000 --capath $CA https://$h/reach.json" > "$T.d/reach.json"
        got="$h"; break
    done
    [ -n "$got" ] || fail "сайт списка не ответил"
    build "$T.d" "$got"
}

# ============================================================================
# Раскладка: сервис -> гео-DoH, у которого для него есть прокси (24.12, идея Kubarev). У каждого свой набор: из 92 сервисов
# прокси есть у fuckingspeedtest для 71, bezmezhau 68, pereval 33, а у semqka для 8 — с одним на все имена остальное не открывалось.
#  - серверы — в порядке списка; следующего спрашиваем только о сервисах, которым прокси ещё не нашлось;
#  - сервис целиком у одного сервера: сайт и вход через разные прокси — два разных адреса для одного сеанса;
#  - «прокси» — не догадка: адрес не из ответа Google DNS и не Cloudflare, ChatGPT на нём отвечает и видит не Россию, и сам
#    сервис через него отвечает. Общий адрес у нескольких имён не доказательство (у dns-ai это сам Cloudflare);
#  - Gemini — у первого, где нет капчи (302 на google.com/sorry); везде капча — у первого с прокси.
# Файл: «# когда|разложено|всего», «# ups список», дальше «адрес DoH|имя для проверки|готовый запрос|имена» («-» — прокси ни у кого)
# ============================================================================
MAP="${VT_GEO_MAP:-/data/adb/vpn_tether_geo_map.txt}"
UA='Mozilla/5.0 (Linux; Android 15) Chrome/140 Mobile'

# ask АДРЕС ФАЙЛ_НОМЕРОВ -> «номер адрес» (первый A). Файлы ответов — a.НОМЕР; не ответившие — второй раз
ask() {
    local d="$T.d" n k pass
    rm -f "$d"/a.*
    for pass in 1 2; do
        rm -f "$d"/cfg.*
        while read -r n; do [ -s "$d/a.$n" ] || echo "$n"; done < "$2" | awk -v d="$d" -v u="$1" -v qf="$d/q" '
            BEGIN { while ((getline l < qf) > 0) q[++k] = l; u = u (index(u, "?") ? "&" : "?") "dns=" }
            { f = d "/cfg." (NR % 4); printf "url = \"%s%s\"\noutput = \"%s/a.%d\"\n", u, q[$1], d, $1 > f }'
        for k in 0 1 2 3; do
            [ -s "$d/cfg.$k" ] && asg "$C -sf --fail-early --no-alpn -m 6 --capath $CA -H 'accept: application/dns-message' -K $d/cfg.$k" &
        done
        wait
        # молчит совсем — второй раз не ждём
        ls "$d"/a.* >/dev/null 2>&1 || break
    done
    while read -r n; do
        [ -s "$d/a.$n" ] && { echo "F $n"; od -An -tu1 -v "$d/a.$n"; }
    done < "$2" | awk '
        function out(  k) { if (id != "") for (k = 13; k + 13 <= n; k++)
            if (b[k] == 0 && b[k+1] == 1 && b[k+2] == 0 && b[k+3] == 1 && b[k+8] == 0 && b[k+9] == 4) { print id, b[k+10] "." b[k+11] "." b[k+12] "." b[k+13]; return } }
        $1 == "F" { out(); id = $2; n = 0; next } { for (i = 1; i <= NF; i++) b[++n] = $i } END { out() }'
}

# проверки — по 8 сразу: pool ЧТО, строки «аргументы» со входа; результат каждая пишет в свой файл
pool() { local i=0 a b c; while read -r a b c; do "$1" "$a" "$b" "$c" & i=$((i + 1)); [ $((i % 8)) = 0 ] && wait; done; wait; }
chk_ip() {   # адрес — прокси? ip.АДРЕС: 1 да
    local l k
    # не ответил — ещё раз: за одним адресом до 20 сервисов, осечка вычеркнула бы все (24.12, MT6580: 25 вместо 61)
    for k in 1 2; do
        l=$(asg "$C -sk -m 7 --resolve chatgpt.com:443:$1 https://chatgpt.com/cdn-cgi/trace" | sed -n 's/^loc=//p')
        [ -n "$l" ] && break
    done
    case "$l" in ''|RU) echo 0 ;; *) echo 1 ;; esac > "$T.d/ip.$1"
}
chk_svc() {   # номер адрес имя: s.НОМЕР: ok | cap
    local r k
    if [ "$3" = gemini.google.com ]; then
        r=$(asg "$C -sk -o /dev/null -m 9 --resolve $3:443:$2 -A '$UA' -w '%{http_code} %{redirect_url}' https://$3/app")
        case "$r" in ''|000*) ;; *google.com/sorry*) echo cap > "$T.d/s.$1" ;; *) echo ok > "$T.d/s.$1" ;; esac
        return
    fi
    for k in 1 2; do
        r=$(asg "$C -sk -m 9 --resolve $3:443:$2 -w '\nVT%{http_code}' https://$3/cdn-cgi/trace" | grep -aE '^(loc=RU|VT000)')
        [ -z "$r" ] && { echo ok > "$T.d/s.$1"; return; }
    done
}

# разложить номера из need по серверам $1, кроме $2; дописывает «номер адрес» в got
spread() {
    local d="$T.d" u n ip x
    for u in $1; do
        [ -s "$d/need" ] || break
        [ "$u" = "$2" ] && continue
        rm -f "$d"/s.*
        # уже спрошен Google (real): те же адреса — не прокси; сети Cloudflare и частные — тоже
        ask "$u" "$d/need" | awk -v rf="$d/real" '
            BEGIN { while ((getline l < rf) > 0) { split(l, w, " "); r[w[2]] = 1 } }
            { split($2, p, "."); a = p[1] + 0; b = p[2] + 0; c = p[3] + 0 }
            ($2 in r) || a == 0 || a == 10 || a == 127 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b < 32) || a >= 224 { next }
            (a == 104 && b >= 16 && b < 28) || (a == 172 && b >= 64 && b < 72) || (a == 162 && (b == 158 || b == 159)) { next }
            (a == 188 && b == 114 && c >= 96 && c < 112) || (a == 141 && b == 101 && c >= 64 && c < 128) || (a == 108 && b == 162 && c >= 192) { next }
            (a == 173 && b == 245 && c >= 48 && c < 64) || (a == 198 && b == 41 && c >= 128) || (a == 190 && b == 93 && c >= 240) { next }
            (a == 8 && ((b == 6 && c == 112) || (b == 47 && c == 69))) { next }
            { print }' > "$d/ans"
        awk '!s[$2]++ { print $2 }' "$d/ans" | while read -r ip; do [ -e "$d/ip.$ip" ] || echo "$ip"; done | pool chk_ip
        while read -r n ip; do
            [ "$(cat "$d/ip.$ip" 2>/dev/null)" = 1 ] && echo "$n $ip $(sed -n "${n}s/ .*//p" "$d/svc")"
        done < "$d/ans" | pool chk_svc
        while read -r n; do
            x=$(cat "$d/s.$n" 2>/dev/null)
            case "$x" in
                ok)  echo "$n $u" >> "$d/got" ;;
                cap) echo "$n"; [ -s "$d/cap" ] || echo "$n $u" > "$d/cap" ;;
                *)   echo "$n" ;;
            esac
        done < "$d/need" > "$d/need2"
        mv -f "$d/need2" "$d/need"
    done
    # Gemini только с капчей — всё равно лучше, чем настоящий адрес
    [ -s "$d/cap" ] && ! grep -q "^$(cut -d' ' -f1 "$d/cap") " "$d/got" && cat "$d/cap" >> "$d/got"
}

# Строки одного сервиса (модуль и сайт) — вместе: новое имя идёт туда же, куда сервис. Первым — имя для проверки: сам
# сервис, если он (или родитель) среди своих имён, иначе первое из них: у twitch.tv прокси нет ни у кого, а у
# gql.twitch.tv, который и нужен, — есть (ревью 24.12: так терялись 11 сервисов)
prep() {   # список сервисов модуля и сайта -> svc (строка = номер) и q (готовые запросы DNS в base64url)
    local d="$T.d"
    { grep -v '^#' "$MODDIR/dns/geo-svc.txt"; [ "$VT_GEO_SITE" = 0 ] || sed -n 's/^# svc //p' "$OUT" 2>/dev/null; } | \
        awk 'NF > 1 && $1 ~ /^[a-z0-9.-]+$/ {
                if (!($1 in nm)) { k[++c] = $1; nm[$1] = "" }
                for (i = 2; i <= NF; i++) if (!s[$i]++) nm[$1] = nm[$1] " " $i }
            END { for (j = 1; j <= c; j++) {
                m = split(nm[k[j]], a, " "); if (!m) continue
                p = a[1]; x = k[j]
                do { for (i = 1; i <= m; i++) if (a[i] == x) p = k[j] } while (sub(/^[^.]*\./, "", x))
                print p nm[k[j]] } }' > "$d/svc"
    [ -s "$d/svc" ] || fail "нет списка сервисов"
    awk 'BEGIN { A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"; for (i = 32; i < 127; i++) O[sprintf("%c", i)] = i }
        {   n = split("0 0 1 0 0 1 0 0 0 0 0 0", b, " "); k = split($1, p, ".")
            for (i = 1; i <= k; i++) { L = length(p[i]); b[++n] = L; for (j = 1; j <= L; j++) b[++n] = O[substr(p[i], j, 1)] }
            b[++n] = 0; b[++n] = 0; b[++n] = 1; b[++n] = 0; b[++n] = 1; s = ""
            for (i = 1; i <= n; i += 3) {
                v = b[i] * 65536 + (i + 1 <= n ? b[i+1] * 256 : 0) + (i + 2 <= n ? b[i+2] : 0)
                s = s substr(A, int(v / 262144) + 1, 1) substr(A, int(v / 4096) % 64 + 1, 1)
                if (i + 1 <= n) s = s substr(A, int(v / 64) % 64 + 1, 1)
                if (i + 2 <= n) s = s substr(A, v % 64 + 1, 1)
            }
            print s }' "$d/svc" > "$d/q"
    : > "$d/got"; : > "$d/real"
}

map_write() {   # got + список -> файл раскладки
    local d="$T.d" ok all n
    awk -v gf="$d/got" -v qf="$d/q" 'BEGIN { while ((getline l < gf) > 0) { split(l, a, " "); g[a[1]] = a[2] }; while ((getline l < qf) > 0) q[++k] = l }
        { n = $0; sub(/^[^ ]* /, "", n); print ((NR in g) ? g[NR] : "-") "|" $1 "|" q[NR] "|" n }' "$d/svc" > "$d/map"
    ok=$(grep -vc '^-' "$d/map"); all=$(grep -c . "$d/map")
    # почти ничего не нашлось — молчала сеть, а не прокси: прежняя раскладка лучше
    [ "$ok" -ge 5 ] || fail "раскладка не собралась: прокси нашёлся для $ok из $all"
    # собрана в плохую минуту: у прежней прокси заметно больше — оставить её (мёртвые серверы убирает redo)
    n=$(sed -n '1s/^# [^|]*|\([0-9]*\)|.*/\1/p' "$MAP" 2>/dev/null)
    [ "$2" = all ] && [ "$(sed -n '2s/^# ups //p' "$MAP" 2>/dev/null)" = "$1" ] && [ $((ok * 10)) -lt $((${n:-0} * 7)) ] && \
        fail "прокси нашлось только для $ok из $all, а было для $n"
    { echo "# $(date '+%Y-%m-%d %H:%M')|$ok|$all"; echo "# ups $1"; cat "$d/map"; } > "$MAP.new" && chmod 600 "$MAP.new" && mv -f "$MAP.new" "$MAP" || fail "не записал $MAP"
    echo "OK $ok|$all"
}

map() {   # "АДРЕСА"
    local d="$T.d"
    [ -n "$1" ] || fail "нет списка гео-DoH"
    prep
    awk '{ print NR }' "$d/svc" > "$d/need"
    ask https://8.8.8.8/dns-query "$d/need" > "$d/real"
    spread "$1" ""
    map_write "$1" all
}

redo() {   # "АДРЕСА" АДРЕС [СЕРВИС]: сервисы этого адреса — на другие; остальные остаются, где были
    local d="$T.d"
    [ -s "$MAP" ] || fail "раскладки ещё нет"
    prep
    awk -v mf="$MAP" -v u="$2" -v one="$3" -v nf="$d/need" -v gf="$d/got" 'BEGIN { FS = "|"; while ((getline < mf) > 0) if ($0 !~ /^#/) m[$2] = $1; FS = " " }
        { split($0, a, " "); s = m[a[1]]; if (s == u && (one == "" || one == a[1])) print NR > nf; else if (s != "" && s != "-") print NR, s > gf }' "$d/svc"
    [ -s "$d/need" ] || fail "у $2 нет сервисов"
    ask https://8.8.8.8/dns-query "$d/need" > "$d/real"
    # капча у всех — Gemini остаётся, где был
    [ -n "$3" ] && echo "$(head -n 1 "$d/need") $2" > "$d/cap"
    spread "$1" "$2"
    map_write "$1"
}

case "$1" in
    update) start; update ;;
    map)    start; map "$2" ;;
    redo)   start; redo "$2" "$3" "$4" ;;
    daily)  start; [ "$3" = 1 ] && ( update ); mkdir -p "$T.d"; map "$2" ;;
    build)  [ -d "$2" ] || fail "нет каталога"; build "$2" "${3:-файл}" ;;
    *) echo "geolist.sh update | map | redo | daily | build КАТАЛОГ"; exit 1 ;;
esac
