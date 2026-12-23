# ft.sh youtube.sh метка
MODULE_DIR=/data/adb/modules/vpn-to-hotspot-usb
sed -n '/^yt_front_own() {/,/^}/p; /^yt_front_hit() {/,/^}/p' $1 > /data/local/tmp/vtft.fn; . /data/local/tmp/vtft.fn
log() { case "$1" in *олн*) W=$((W + 1)) ;; *) R=$((R + 1)) ;; esac; }
ss() { :; }; yt_google_probe() { :; }; yt_front_sync() { :; }
c() { n=$1; shift; NET_KEY=x; YT_DEAD_ON_TS=0; YT_FRONT_HOLD_KEY=""; YT_FRONT_HOLD=0; YT_FRONT_LIST=""; YT_FRONT_DEAD=""; YT_RETRY_WIN=600; YT_QWAVE_UNTIL=0; YT_FRONT_TTL=900; W=0; R=0; t=1000
  for a in "$@"; do yt_front_hit $a $t; yt_front_hit $a $((t + 3)); t=$((t + 5)); done; echo "$L | $n: волн $W, отказов $R"; }
L=$2; m="35.190.25.25 35.186.241.51 130.211.34.183 107.178.240.159"; g="172.217.112.4 172.217.114.4 172.217.116.4"
c "4 Mixpanel" $m; c "3 YouTube" $g; c "2 Mixpanel + 1 YouTube" 35.190.25.25 35.186.241.51 172.217.112.4; c "3 YouTube + Mixpanel между" 172.217.112.4 35.190.25.25 172.217.114.4 35.186.241.51 172.217.116.4; c "2 YouTube" 172.217.112.4 172.217.114.4
rm -f /data/local/tmp/vtft.fn
