cd /data/local/tmp/un/wp; sed '/^echo "## до/,$d' pen.sh > lib.sh; . ./lib.sh; MQ=1701,443,8443,4443,4500,500,8095
$V 3998 -c "$P line.py $W 162.159.198.2 ${T:-70} ap.bin $MQ" > c1 2>&1 & $V 3998 -c "$P line.py $W 162.159.199.2 ${T:-70} ap.bin $MQ" > c2 2>&1 &
sleep 15; for i in 1 2 3; do echo "пачка $(date +%T)"; burst & b=$!; wait $b; done; echo "конец $(date +%T)"; wait; cat c1 c2; grep -E '^warp=' $M/status
