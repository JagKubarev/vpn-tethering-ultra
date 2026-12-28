A=$1; C="/c/Program Files/Google/Chrome/Application/chrome.exe"; P="$(cygpath -w "$TEMP")\\vtchr"
for l in 0 1 2; do $A forward tcp:$((28180+l)) tcp:$((28180+l)) >/dev/null; done
run() { t0=$(date +%s%N); n=$(timeout 18 "$C" --headless=new --user-data-dir="$P$1" --no-first-run --disable-extensions --disable-background-networking --disable-component-update --disable-sync --proxy-server=socks5://127.0.0.1:$((28180+$1)) --timeout=11000 --dump-dom "https://$2" 2>/dev/null | tee "$TEMP/dom$1" | wc -c); echo "П$(($1+1)) $2 dom=$n $(grep -oE "ERR_[A-Z_]+" "$TEMP/dom$1" | head -1) «$(grep -oE "<title>[^<]*" "$TEMP/dom$1" | head -1 | cut -c8-50)» $(( ($(date +%s%N)-t0)/1000000 ))мс"; }
lane() { for u in discord.com/ x.com/ nnmclub.to/ doh.fuckingspeedtest.com/; do run $1 $u; done; }
for l in 0 1 2; do lane $l & done; wait; for l in 0 1 2; do $A forward --remove tcp:$((28180+l)); rm -rf "$(cygpath "$P")$l"; done
