# raw.sh — сырые данные без TLS и без приёмов (gid 3998, мимо обхода): что отвечает закрытый адрес
V=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; cd /data/local/tmp/un; mkdir -p rw; chmod 755 rw
printf 'SSH-2.0-OpenSSH_9.6\r\n' > rw/ssh; head -c 200 /dev/urandom > rw/rnd200; head -c 9000 /dev/urandom > rw/rnd9000; printf 'GET / HTTP/1.1\r\nHost: a.b\r\n\r\n' > rw/http; printf 'x\r\n\r\n' > rw/x; chmod 644 rw/*
for r in 1 2; do for h in 77.111.247.19 77.111.247.20 217.144.190.216 109.120.187.249; do for p in 443 80 22; do for k in ssh rnd200 rnd9000 http x; do
 [ $p != 443 ] && case $k in rnd9000|x) continue;; esac
 ( o=$($V 3998 -c "(cat rw/$k; sleep 3) | timeout 5 nc -w 4 $h $p 2>&1 | head -c 24 | xxd -p" </dev/null); echo "$h $p $k $r ${o:-пусто}" ) & done; done; done; wait; done | sort
