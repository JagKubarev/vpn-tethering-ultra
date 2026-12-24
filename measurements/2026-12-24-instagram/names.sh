#!/system/bin/sh
# Какие серверы картинок Meta закрыты и отдают ли их имена 57.144.74.192 и 31.13.72.53. Группы сторожа gmw2.sh (3984 — с обходом)
M=/data/adb/modules/vpn-to-hotspot-usb; D=/data/local/tmp/ign; mkdir -p $D
g() { $M/bin/vtgid-arm64 3984 -c "$M/bin/curl -s --capath /apex/com.android.conscrypt/cacerts -o /dev/null -m 4 --resolve $1:443:$2 -w '%{http_code}/%{time_appconnect}' https://$1/"; }
one() { a=$(ping -c1 -W2 $1 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p'); [ -n "$a" ] || return
 echo "$1 $a сам: $(g $1 $a) $(g $1 $a) | 57.144.74.192: $(g $1 57.144.74.192) | 31.13.72.53: $(g $1 31.13.72.53)" > $D/$1; }
k=0; for p in hel3-1 arn2-1 arn2-2 fra3-1 fra3-2 fra5-1 fra5-2 ams2-1 ams4-1 waw1-1 waw2-1 cph2-1 vie1-1 lhr8-1 cdg4-1 mxp1-1 sof1-1 otp1-1 prg1-1 sin6-1; do one scontent-$p.cdninstagram.com & k=$((k+1)); [ $((k % 5)) = 0 ] && wait; done
for n in scontent-hel3-1.xx.fbcdn.net scontent-arn2-1.xx.fbcdn.net scontent.xx.fbcdn.net static.xx.fbcdn.net video-hel3-1.xx.fbcdn.net; do one $n & done; wait; cat $D/*; rm -rf $D
