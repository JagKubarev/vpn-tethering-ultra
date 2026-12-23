#!/system/bin/sh
# Проба «гонка QUIC вместо гонки TCP» для приложения YouTube: sh vtq.sh on [СРАЗУ ШАГ_МС ВСЕГО] | both | off | status
# Модуль не меняет: YT_RACE=0 в конфиге на время пробы, правила держит сторож ниже; off возвращает всё назад
D=/data/local/tmp/vtq; I="/system/bin/iptables -w 2"; P=5359; G=3989; C=/data/adb/vpn_tether.conf
VG=/data/adb/modules/vpn-to-hotspot-usb/bin/vtgid-arm64; LST=/data/local/tmp/vpn_tether_ytramp.list; Q=VPN_YT_RAMPQ
U=$(stat -c %u /data/data/com.google.android.youtube)
M="-m mark --mark 0x40000000/0x40000000 -j RETURN"; O="-m owner --gid-owner $G -j RETURN"; A="-p udp --dport 443 -m owner --gid-owner $G -j ACCEPT"
wan() { ip route get 77.88.8.8 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1; }
hook_off() {
 $I -t nat -S OUTPUT | sed -n 's/^-A \(OUTPUT .*-j VT_QRACE\)$/\1/p' | while read -r l; do $I -t nat -D $l; done
 $I -t nat -D OUTPUT $O 2>/dev/null; $I -t nat -F VT_QRACE 2>/dev/null; $I -t nat -X VT_QRACE 2>/dev/null
 $I -D $Q $M 2>/dev/null; $I -D OUTPUT $A 2>/dev/null
}
hook_on() {
 hook_off; $I -t nat -N VT_QRACE
 for n in $(grep -v '^0\.0\.0\.0' $LST); do $I -t nat -A VT_QRACE -d "$n" -p udp -j REDIRECT --to-ports $P; done
 $I -t nat -I OUTPUT 1 -o "$1" -p udp --dport 443 -m owner --uid-owner "$U" -j VT_QRACE; $I -t nat -I OUTPUT 1 $O
}
conf() { if grep -q '^YT_RACE=' $C; then sed -i "s/^YT_RACE=.*/YT_RACE=$1/" $C; else echo "YT_RACE=$1" >> $C; fi; sh /data/adb/modules/vpn-to-hotspot-usb/webctl.sh apply; }
stopall() { for f in watch race; do p=$(cat $D/$f.pid 2>/dev/null); [ -n "$p" ] && grep -q vtq /proc/$p/cmdline 2>/dev/null && kill $p; done
 rm -f /data/local/tmp/vtq/watch.pid /data/local/tmp/vtq/race.pid; }
case "$1" in
on) sh "$0" stop; conf 0; echo "${2:-4} ${3:-150} ${4:-12}" > $D/args; setsid sh "$0" watch </dev/null >>$D/watch.log 2>&1 & sleep 4; sh "$0" status ;;
both) conf 1; sh "$0" status ;;   # обе гонки разом: после on
watch) echo $$ > $D/watch.pid; w0=""; s0=""; echo -1000 > /proc/$$/oom_score_adj
 while :; do w=$(wan); case "$w" in ''|tun*|warp*|wg*) hook_off; w0=""; sleep 3; continue ;; esac
  p=$(cat $D/race.pid 2>/dev/null)
  if [ "$w" != "$w0" ] || ! kill -0 "${p:-x}" 2>/dev/null; then [ -n "$p" ] && kill $p 2>/dev/null
   $VG $G -c "echo \$\$ > $D/race.pid; exec $D/vtqrace $w $P $(cat $D/args)" >>$D/race.log 2>&1 & sleep 1; w0=$w; s0=""; fi
  s=$(md5sum < $LST); { [ "$s" = "$s0" ] && $I -t nat -S OUTPUT | grep -q VT_QRACE; } || { hook_on "$w"; s0=$s; }
  # отказ QUIC к стойкам модуль ставит для всех — пропускаем только гонку и её подделки (метка nfqws2)
  $I -S $Q 2>/dev/null | sed -n 2p | grep -q 0x40000000 || { $I -D $Q $M 2>/dev/null; $I -I $Q 1 $M; }
  # саму гонку — в OUTPUT: цепочка модуля вызывается и из FORWARD, owner там ядро не принимает
  $I -S OUTPUT | sed -n 2p | grep -q "gid-owner $G" || { $I -D OUTPUT $A 2>/dev/null; $I -I OUTPUT 1 $A; }
  sleep 3; done ;;
stop) stopall; hook_off ;;
off) sh "$0" stop; conf 1; sh "$0" status ;;
status) grep ^YT_RACE= $C; p=$(cat $D/race.pid 2>/dev/null); echo "гонка QUIC: $([ -n "$p" ] && tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null || echo нет)"
 echo "правил: $($I -t nat -S | grep -c "to-ports $P")"; $I -S $Q | sed -n 2p; $I -S OUTPUT | sed -n 2p; tail -n 5 $D/race.log 2>/dev/null ;;
esac
