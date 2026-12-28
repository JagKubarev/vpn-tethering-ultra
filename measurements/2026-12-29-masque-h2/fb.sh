CHAIN_ZAPRET=OUT; CHAIN_ZAPRET_IN=IN; ZAPRET_MQ_NET=N; ZAPRET_MQ_BIT=B; DNSPROXY_GID=3999; WARP_MQ_UID=1000; iptables=ipt; t=ipt
zapret_cap() { [ $1 = own ]; }
ipt() { case "$*" in *$BAD*) return 1 ;; esac; echo "  $*"; }
run() {
        [ "$t" = "$iptables" ] && ! zapret_cap cb && [ -n "$DNSPROXY_GID" ] && [ -n "$WARP_MQ_UID" ] && zapret_cap own && \
            { $t -t mangle -A "$CHAIN_ZAPRET" -p tcp -d "$ZAPRET_MQ_NET" -m owner --uid-owner "$WARP_MQ_UID" \
                --gid-owner "$DNSPROXY_GID" -m connmark --mark "$ZAPRET_MQ_BIT/$ZAPRET_MQ_BIT" -j RETURN 2>/dev/null || \
              $t -t mangle -A "$CHAIN_ZAPRET" -p tcp -d "$ZAPRET_MQ_NET" -m owner --uid-owner "$WARP_MQ_UID" \
                --gid-owner "$DNSPROXY_GID" -j RETURN 2>/dev/null; }
        [ "$t" = "$iptables" ] && ! zapret_cap cb && [ -n "$DNSPROXY_GID" ] && [ -n "$WARP_MQ_UID" ] && zapret_cap own && \
            { $t -t mangle -A "$CHAIN_ZAPRET_IN" -p tcp -s "$ZAPRET_MQ_NET" -m length --length 100:65535 \
                -j CONNMARK --set-xmark "$ZAPRET_MQ_BIT/$ZAPRET_MQ_BIT" 2>/dev/null || \
              $t -t mangle -I "$CHAIN_ZAPRET" 1 -p tcp -d "$ZAPRET_MQ_NET" -m owner --uid-owner "$WARP_MQ_UID" \
                --gid-owner "$DNSPROXY_GID" -j RETURN 2>/dev/null; }
}
echo "умеет всё"; BAD=zzz; run; echo "нет -m connmark"; BAD="-m connmark"; run; echo "нет цели CONNMARK"; BAD="-j CONNMARK"; run
