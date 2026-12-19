#!/system/bin/sh
# Ссылка на видео (yt-dlp из Termux), как links.sh ChatGPT 18.12. Пишет $D/url
[ "$(id -u)" = 0 ] || exit 1
D=/data/local/tmp/gzf; mkdir -p $D; umask 077; T=/data/data/com.termux/files
id=${1:-eRsGyueVLvQ}
PREFIX=$T/usr HOME=$T/home TMPDIR=$T/usr/tmp PATH=$T/usr/bin:$T/usr/bin/applets LD_LIBRARY_PATH=$T/usr/lib LANG=en_US.UTF-8 timeout 60 "$T/usr/bin/yt-dlp" --ignore-config --no-cache-dir --no-warnings --retries 1 --extractor-retries 1 -f 397 -g "https://www.youtube.com/watch?v=$id" > $D/url 2> $D/url.err
grep -oE '^https://[^/]+|(mn|itag|clen|expire)=[^&]+' $D/url | tr '\n' ' '; echo; head -c 200 $D/url.err
