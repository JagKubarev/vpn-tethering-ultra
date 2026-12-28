M=/data/adb/modules/vpn-to-hotspot-usb; U=/data/local/tmp/un
ex() { $M/bin/vtgid-arm64 3998 -c "curl -s -m 5 'http://ip-api.com/line/?fields=as'" </dev/null | tr '\n' ' '; }
i=0; while [ $i -lt 40 ] && ! grep -q '^warp_chain=up' $M/status; do sleep 1; i=$((i+1)); done; grep '^warp_chain=' $M/status
n=1; ok=0; while [ $n -le 8 ]; do x=$(sh $M/webctl.sh net-renew 2>&1 | tail -1 | cut -c1-60); e=""; i=0; while [ $i -lt 12 ]; do sleep 2; e=$(ex); case "$e" in AS*) break;; esac; i=$((i+1)); done
echo "$(date +%T) $n: $e ($x)"; case "$e" in *AS31133*|"") ;; *) ok=1; break;; esac; n=$((n+1)); done
[ $ok = 1 ] || { echo "мягкий не выпал"; exit; }
sleep 12; cd $U; echo 0 > port; rm -f oS1 oS2
sh unG.sh lA $U/oS1 1 "П1 П2 TLS-один TLS-HTTP"; sleep 3; sh unG.sh lA $U/oS2 1 "П2 П1 голый П3"; echo "$(date +%T) ГОТОВО $(ex)"
