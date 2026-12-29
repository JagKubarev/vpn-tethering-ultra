# gwatch3.sh СЕКУНД — поймать волну приёмом 1 на стенде и сразу проверить модуль: gw.sh (2 круга с первого раза)
cd /data/local/tmp/un || exit 1; end=$(($(date +%s)+$1))
while [ $(date +%s) -lt $end ]; do r=$(sh ctl.sh); echo "$r"; case "$r" in *"П1 молчит 2/2, П3 0/2"*) sh gw.sh; sh ctl.sh; exit 0 ;; esac; sleep 6; done; echo "волны не было"
