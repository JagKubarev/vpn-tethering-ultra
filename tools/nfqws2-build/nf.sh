set -e
W=$1; T=$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin
P=${2:-arm64}; PG=
case $P in arm64) CC="$T/clang.exe --target=aarch64-linux-android21"; PG=-Wl,-z,max-page-size=16384 ;; arm) CC="$T/clang.exe --target=armv7a-linux-androideabi21 -mthumb" ;; esac
S=$W/src; O=$W/nfo-$P; rm -rf $O; mkdir -p $O
Q=$S/libnetfilter_queue-1.0.5; [ -f $Q/.patched ] || { patch -p1 -d $Q -i $S/zapret2-1.0.9/.github/workflows/libnetfilter_queue-android.patch && touch $Q/.patched; }
I="-I$S/libnfnetlink-1.0.2/include -I$S/libmnl-1.0.5/include -I$Q/include"
F="-Oz -ffunction-sections -fdata-sections -fPIC -w -Wno-implicit-function-declaration -D_GNU_SOURCE -DHAVE_CONFIG_H -I$W/cfg"
for d in libnfnetlink-1.0.2/src libmnl-1.0.5/src libnetfilter_queue-1.0.5/src libnetfilter_queue-1.0.5/src/extra; do for f in $S/$d/*.c; do
 n=$(echo $d | tr / _)_$(basename $f .c).o; ( cd $S/$d; $CC $F $I -I. -I$S/$d -I$Q/src -c $(basename $f) -o $O/$n ); done; done
rm -f $W/libnf-$P.a; $T/llvm-ar.exe rcs $W/libnf-$P.a $O/*.o
mkdir -p $W/luainc; cp $S/luajit2-2.1-20250826/src/{lua.h,luaconf.h,lualib.h,lauxlib.h,luajit.h,lua.hpp} $W/luainc/
one() { # исходники выход метка
 ( cd $1; $CC -s -std=gnu99 -Os -flto -ffunction-sections -fdata-sections -fPIE -w -DZAPRET_GH_VER=$3 -DZAPRET_GH_HASH=local $I -I$W/luainc -DLUAJIT -o $2 *.c crypto/*.c andr/*.c $W/libluajit-$P.a $W/libnf-$P.a -lz -lm -flto -Wl,--gc-sections -pie -llog $PG ); }
rm -rf $S/orig; mkdir $S/orig; tar xzf $S/z.tgz -C $S/orig
one $S/orig/zapret2-1.0.9/nfq2 $W/nfqws2-orig-$P v1.0.9-ctl & one $S/zapret2-1.0.9/nfq2 $W/nfqws2-fix-$P v1.0.9-vt1 & wait
ls -l $W/nfqws2-*-$P
