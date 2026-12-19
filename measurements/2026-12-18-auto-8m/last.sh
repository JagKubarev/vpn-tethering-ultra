#!/system/bin/sh
cd /data/local/tmp/vt8m1812 || exit 1
umask 077
echo '74.125.111.131 rr3---sn-aj5goc-5x.googlevideo.com 247_UXqq0ZvbOnk' >targetsG
echo '74.125.111.131 rr3---sn-aj5goc-5x.googlevideo.com 247_Y-rmzh0PI3c' >targetsH
sh /data/local/tmp/vt8m1812-run.sh G 10 || exit 2
if [ -s skipG ]; then sh /data/local/tmp/vt8m1812-run.sh H 10; fi
