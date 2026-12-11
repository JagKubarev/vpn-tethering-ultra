#!/system/bin/sh
# Проверка YouTube API (scan.sh api СТРАТЕГИЯ, кнопка в WebUI): стратегия против текущей сети на двух адресах
# youtubei.googleapis.com, на каждом — два запроса через 10 с (второй — по тому же соединению, если оно живо).
# Подключается из scan.sh: группа сканера, замок, временная папка и правила очереди — его.
# Только по кнопке: каждая проверка — настоящие запросы к API с именем, а стратегия с плохим профилем Google
# может навлечь штраф адреса (10–11.12); после подбора сама не запускается
api_seq() {
    awk -v q="$Q" '$1==q {print $8; exit}' /proc/net/netfilter/nfnetlink_queue 2>/dev/null
}
api_result() { printf 'R|%s|%s|%s|%s|%s\n' "$strategy" "$addr" "$1" "$2" "$3" >> "$api_rows"; }
api_same_network() {
    [ "$(sed -n 's/^wan=//p' "$MODDIR/status")" = "$WAN" ] && [ "$(sh "$ZDIR/netid.sh" "$WAN" 2>/dev/null | head -1)" = "$NETID" ]
}
api_pair() {
    local before after http tcp tls first total bytes rc fresh port ip leg oldport="" verdict
    before=$(api_seq)
    if [ -z "$before" ] || ! kill -0 "$NQPID" 2>/dev/null; then api_result 0 invalid 0; return; fi
    rm -f "$TMP/api.1" "$TMP/api.2"
    "$QC" -4 --http1.1 --noproxy '*' --interface "$WAN" --resolve "$host:443:$addr" --capath "$CA" \
        --rate 6/m --max-time 6 --max-filesize 524288 -s -H 'Content-Type: application/json' --data-binary "@$TMP/api.json" \
        -w '%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{size_download} %{exitcode} %{num_connects} %{local_port} %{remote_ip}\n' \
        -o "$TMP/api.1" "$url" -o "$TMP/api.2" "$url" > "$TMP/api.metrics" 2>/dev/null
    after=$(api_seq)
    if ! api_same_network || [ -z "$after" ] || [ "$after" = "$before" ] || [ "$(wc -l < "$TMP/api.metrics")" -ne 2 ] || ! kill -0 "$NQPID" 2>/dev/null; then
        api_result 0 invalid 0; return
    fi
    leg=0
    while read -r http tcp tls first total bytes rc fresh port ip; do
        leg=$((leg+1))
        if [ "$http" = 200 ] && [ "$rc" = 0 ] && [ "$ip" = "$addr" ] && [ "$(tr -d '[:space:]' < "$TMP/api.$leg" 2>/dev/null)" = "$expected" ]; then
            verdict=ok
            if [ "$leg" = 2 ]; then
                if [ "$fresh" = 0 ] && [ "$port" = "$oldport" ]; then verdict=reused; else verdict=new; fi
            fi
        elif [ "$http" != 000 ]; then verdict="http-$http"
        elif [ "$rc" = 60 ]; then verdict=cert
        elif [ "$rc" != 28 ] && [ "$rc" != 35 ] && [ "$rc" != 56 ] && [ "$rc" != 7 ]; then verdict="curl-$rc"
        elif [ "$tcp" = 0.000000 ] && [ "$fresh" = 0 ] && [ "$leg" = 2 ] && [ "$oldport" = "$port" ] && [ "$port" != -1 ]; then verdict=nohttp
        elif [ "$tcp" = 0.000000 ]; then verdict=tcp
        elif [ "$tls" = 0.000000 ]; then verdict=tls
        else verdict=nohttp; fi
        api_result "$leg" "$verdict" "$first"
        oldport=$port
    done < "$TMP/api.metrics"
}
api_prepare() {
    host=youtubei.googleapis.com
    expected='{"currentVideoEndpoint":{"watchEndpoint":{"videoId":"jNQXAC9IVRw"}}}'
    url="https://$host/youtubei/v1/next?prettyPrint=false&fields=currentVideoEndpoint/watchEndpoint/videoId"
    addresses=$(doh_ip "$host" 5 8 | awk -F. 'NF==4 && seen[$0]++==0 {print; if (++n==2) exit}')
    [ -n "$addresses" ] || return 1
    printf '%s\n' '{"context":{"client":{"clientName":"WEB","clientVersion":"2.20261204.00.00","hl":"en"}},"videoId":"jNQXAC9IVRw"}' > "$TMP/api.json"
}
api_run() {
    nq_up "z2:$strategy"
    api_pair
    if [ -n "$NQPID" ]; then
        kill "$NQPID" 2>/dev/null; sleep 0.3
        kill -0 "$NQPID" 2>/dev/null && kill -9 "$NQPID" 2>/dev/null
        wait "$NQPID" 2>/dev/null; NQPID=""
    fi
}
api_check() {
    local host url expected addr strategy order baseline addresses n=0 api_rows="$OUT.results"
    baseline=$(sed -n 's/^zapret2_strategy=//p' "$MODDIR/status" | head -1)
    baseline=${baseline%+}
    case "$baseline" in ''|*[!A-Za-z0-9_-]*) baseline="" ;; esac
    [ -s "$ZAPRET2_DIR/strategies/$baseline.conf" ] && [ "$baseline" != "$SITES_ARG" ] || baseline=""
    st stage="ищу два адреса YouTube API"
    api_prepare || { st state=error msg="нет IPv4 для YouTube API"; return 1; }
    S_total=$(echo "$addresses" | wc -w); [ -z "$baseline" ] || S_total=$((S_total*2))
    printf 'M|%s|%s|%s|%s\n' "$(date '+%d.%m %H:%M')" "${NETID#*"|"}" "$SITES_ARG" "$baseline" > "$OUT.results"
    if ! $IPT -t mangle -I POSTROUTING 1 $RULE || ! $IPT -t mangle -I PREROUTING 1 $RULE_IN; then
        st state=error msg="не удалось поставить правила очереди"; return 1
    fi
    for addr in $addresses; do
        n=$((n+1)); order="$baseline $SITES_ARG"; [ "$n" = 1 ] || order="$SITES_ARG $baseline"
        for strategy in $order; do
            if ! api_same_network; then st state=error msg="сменилась сеть"; return 1; fi
            st stage="$strategy · $addr"
            api_run
            S_done=$((S_done+1))
        done
    done
    st state=done stage="готово" msg="проверка API завершена"
}

