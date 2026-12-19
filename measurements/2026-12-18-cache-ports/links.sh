#!/system/bin/sh
umask 077
D=/data/local/tmp/vtports1812
mkdir -p "$D" && cd "$D" || exit 1
T=/data/data/com.termux/files
for id in "$@"; do
  PREFIX=$T/usr HOME=$T/home TMPDIR=$T/usr/tmp PATH=$T/usr/bin:$T/usr/bin/applets LD_LIBRARY_PATH=$T/usr/lib LANG=en_US.UTF-8 timeout 45 "$T/usr/bin/yt-dlp" --ignore-config --no-cache-dir --no-warnings --retries 1 --extractor-retries 1 -f 397 -g "https://www.youtube.com/watch?v=$id" >"$id.url" 2>err
  if grep -Eq '^https://[a-z0-9.-]+\.googlevideo\.com/' "$id.url"; then
    printf '%s ' "$id"
    grep -oE '^https://[^/]+|(mn|itag|clen|expire)=[^&]+' "$id.url" | tr '\n' ' '
    echo
  else echo "$id failed"; head -c 150 err | cut -d '?' -f1; echo; fi
done
