cd /data/local/tmp/un/wp; sed '/^echo "## до/,$d' pen.sh > lib.sh; . ./lib.sh; MQ=1701,443,8443,4443,4500,500,8095
f() { $V 3998 -c "$P $*" 2>&1; }
f flow.py $W 162.159.198.2 ap.bin $MQ 16; f flow.py $W 162.159.199.2 ap.bin $MQ 16
for b in cf di yt; do f line.py $W 162.159.198.2 6 $b.bin $MQ > l$b & done; f line.py warp0 162.159.198.2 6 cf.bin $MQ > lw & wait; f flow.py warp0 162.159.198.2 ap.bin $MQ 16 > lw2; for b in cf di yt w w2; do echo "== $b"; cat l$b; done
