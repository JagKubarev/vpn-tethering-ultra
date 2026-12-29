cd /data/local/tmp/un; sh fr.sh on >/dev/null; rm -f o; TM=3 sh uu.sh gs0 gt0 o 1; sh fr.sh off; echo "$(date +%T) стенд: П1 молчит $(grep -c "^П1 .* 000 " o)/2, П3 $(grep -c "^П3 .* 000 " o)/2"
