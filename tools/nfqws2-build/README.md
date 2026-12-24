# nfqws2 1.0.9 с правкой сборки ClientHello (arm64 и armv7)

`reasm-early-data.patch`: официальный nfqws2 бросает сборку, если за ClientHello длиннее пакета в тех же пакетах идут данные 0-RTT, и
приветствие уходит открытым (замер — `measurements/2026-12-24-facebook`). С правкой буфер расширяется, приём получает всё вместе.

Сборка на Windows (Git Bash, NDK 28, телефон той же архитектуры по adb: на нём запускаются вспомогательные программы LuaJIT):
1. В `$W/src` распаковать: zapret2 v1.0.9 (архив оставить как `z.tgz`), openresty/luajit2 v2.1-20250826, libnfnetlink 1.0.2, libmnl 1.0.5,
   libnetfilter_queue 1.0.5 — те же версии, что в сборке автора. Применить патч: `patch -p1 -d zapret2-1.0.9`.
2. `mkdir $W/cfg; echo '#define HAVE_VISIBILITY_HIDDEN 1' > $W/cfg/config.h`
3. `NDK=… ADB=… bash lj.sh $W arm64`, затем `NDK=… bash nf.sh $W arm64` (или `arm`) — `nfqws2-fix-…` и для сравнения `nfqws2-orig-…` без правки.
   Телефонов несколько — выбрать `ANDROID_SERIAL`.

`upstream.md` — текст для автора nfqws2, отправлен 24.12.2026: https://github.com/bol-van/zapret2/issues/400
