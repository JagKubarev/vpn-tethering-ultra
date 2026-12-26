#!/system/bin/sh
# Ссылки на большой файл Google (установщик Android Studio) с разных видеостоек: адреса те же, что у роликов, имя в ClientHello — googlevideo,
# Host — gvt1. На раздающем телефоне; строки «имя адрес путь». В ссылках адрес абонента — наружу и в репозиторий не класть
C=/data/adb/modules/vpn-to-hotspot-usb/bin/curl; F=edgedl/android/studio/install/2024.2.1.11/android-studio-2024.2.1.11-windows.exe
for i in 1 2 3 4 5 6 7 8; do $C -sI -m 9 "http://redirector.gvt1.com/$F" | tr -d '\r' | sed -n 's#^[Ll]ocation: http[s]*://##p'; done | while read -r u; do
 h=${u%%/*}; h=${h%.gvt1.com}; sn=${h#*---}; for n in 1 2 3 4 5 6 7 8; do echo "rr$n---$sn ${u#*/}"; done; done | sort -u -k1,1 | while read -r h p; do
 a=$(ping -c1 -W1 $h.googlevideo.com 2>/dev/null | head -1 | grep -oE '\([0-9.]+\)' | head -1 | tr -d '()'); [ -n "$a" ] && echo "$h $a $p"; done
