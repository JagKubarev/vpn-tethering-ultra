set -e
W=$1; T=$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin
case "${2:-arm64}" in
arm64) CC="$T/clang.exe --target=aarch64-linux-android21"; LA=arm64; SF=0; DF="-D P64 -D HFABI -D VER=80"; XC= ;;
arm) CC="$T/clang.exe --target=armv7a-linux-androideabi21 -mthumb"; LA=arm; SF=1; DF="-D VER=70"; XC=-DLUAJIT_USE_SYSMALLOC ;;
esac
P=${2:-arm64}; X=${ADB:-adb}
R=/data/local/tmp/ljb; cd $W/src/luajit2-2.1-20250826/src
A="-DLUAJIT_TARGET=LUAJIT_ARCH_$LA -DLJ_ARCH_HASFPU=1 -DLJ_ABI_SOFTFP=$SF -DLUAJIT_DISABLE_FFI $XC"
apush() { MSYS_NO_PATHCONV=1 $X push "$1" "$2" >/dev/null; }; ash() { MSYS_NO_PATHCONV=1 $X shell "$@"; }; apull() { MSYS_NO_PATHCONV=1 $X pull "$1" "$2" >/dev/null; }
$CC -O2 -o host/minilua host/minilua.c -lm
ash "rm -rf $R; mkdir -p $R"; cp ../.relver luajit_relver.txt; cd ..; tar --owner=0 --group=0 -cf ../ljb.tar src dynasm; cd src; apush ../../ljb.tar $R/a.tar
ash "cd $R && tar xof a.tar && cd src && chmod 755 host/minilua && ./host/minilua host/genversion.lua && ./host/minilua ../dynasm/dynasm.lua -D ENDIAN_LE -D JIT -D DUALNUM -D FPU $DF -o host/buildvm_arch.h vm_$LA.dasc && ls -l luajit.h host/buildvm_arch.h"
apull $R/src/luajit.h luajit.h; apull $R/src/host/buildvm_arch.h host/buildvm_arch.h
$CC -O2 -I. $A -o host/buildvm host/buildvm.c host/buildvm_asm.c host/buildvm_peobj.c host/buildvm_lib.c host/buildvm_fold.c
apush host/buildvm $R/src/host/buildvm
L="lib_base.c lib_math.c lib_bit.c lib_string.c lib_table.c lib_io.c lib_os.c lib_package.c lib_debug.c lib_jit.c lib_ffi.c lib_buffer.c"
ash "cd $R/src && chmod 755 host/buildvm && ./host/buildvm -m elfasm -o lj_vm.S && for m in bcdef ffdef libdef recdef; do ./host/buildvm -m \$m -o lj_\$m.h $L || exit 1; done; ./host/buildvm -m folddef -o lj_folddef.h lj_opt_fold.c && ls -l lj_vm.S lj_*def.h"
for f in lj_vm.S lj_bcdef.h lj_ffdef.h lj_libdef.h lj_recdef.h lj_folddef.h; do apull $R/src/$f $f; done; ash "rm -rf $R"
mkdir -p $W/lj-$P; rm -f $W/lj-$P/*; $CC -c -o $W/lj-$P/lj_vm.o lj_vm.S
for f in lj_*.c lib_*.c; do echo $f; done | xargs -P 8 -I{} $CC -Oz -ffunction-sections -fdata-sections -fPIC -fomit-frame-pointer -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE -U_FORTIFY_SOURCE -DLUAJIT_UNWIND_EXTERNAL -funwind-tables -DLUAJIT_DISABLE_FFI $XC -c {} -o $W/lj-$P/{}.o
rm -f $W/libluajit-$P.a; $T/llvm-ar.exe rcs $W/libluajit-$P.a $W/lj-$P/*.o; ls -l $W/libluajit-$P.a
