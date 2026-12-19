#!/system/bin/sh
cd /data/local/tmp/vt8m1812 || exit 1
umask 077
cat >targetsB <<'EOF'
173.194.160.163 rr3---sn-aj5go5-5i.googlevideo.com 398_R6MlUcmOul8
74.125.111.131 rr3---sn-aj5goc-5x.googlevideo.com 6avG3Xbi0uo
EOF
sh /data/local/tmp/vt8m1812-run.sh B 10 || exit 2
[ -s skipB ] || exit 0
# Only retry addresses redirected in the first pair.
awk -F, '$2 == 1 && ($8 == 302 || $8 == 403 || $8 == 400) {print $4}' resultsB.csv >initialB
[ -s initialB ] || exit 0
{
    if grep -Fxq 173.194.160.163 initialB; then echo '173.194.160.163 rr3---sn-aj5go5-5i.googlevideo.com Q1fMMYyt0I4'; fi
    if grep -Fxq 74.125.111.131 initialB; then echo '74.125.111.131 rr3---sn-aj5goc-5x.googlevideo.com 398_QkIr1-lDPW0'; fi
} >targetsC
sh /data/local/tmp/vt8m1812-run.sh C 10
