# Opera внутри WARP: на время проверки сеть 77.111.244.0/22 — в туннель (таблица 3996); правило снимается само
trap 'ip rule del pref 2961 2>/dev/null' EXIT; trap 'exit 1' INT TERM HUP; ip rule add pref 2961 to 77.111.244.0/22 lookup 3996 || exit 1
P0=18094 timeout 45 sh /data/local/tmp/vto_ovr.sh $1
