#!/usr/bin/env bash
#
# mayhem/build.sh — build kvmtool's fuzz targets and its functional self-test.
#
# 1) upstream's own build (`make`, upstream flags/compiler): ./lkvm, plus the
#    BIOS blob and guest-init objects, which are data (16-bit real-mode code /
#    a static guest binary) linked unchanged into the harnesses;
# 2) every lkvm object except main.o again with afl-clang-fast +
#    $SANITIZER_FLAGS + $DEBUG_FLAGS into mayhem/build-afl/;
# 3) the AFL file-input harnesses in mayhem/harnesses/ against those objects;
# 4) mayhem/bin/kvmtool_selftest against upstream's normally-built objects.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${FUZZ_CC:=afl-clang-fast}"
export SANITIZER_FLAGS DEBUG_FLAGS MAYHEM_JOBS COVERAGE_FLAGS
# UBSan's `null`, `object-size` and `alignment` checks are relaxed (only those): kvmtool's
# include/linux/stddef.h defines offsetof() as &((TYPE *)0)->MEMBER, so every
# container_of()/list walk is a "member access within null pointer" report on
# every input (object-size reports the same construct once optimized).  A real
# NULL dereference still faults and ASan reports it as a SEGV; ASan covers the
# out-of-bounds accesses object-size would.  `alignment` is relaxed too: the
# virtio-mmio register file (struct virtio_mmio_hdr, packed, at an odd offset in
# struct virtio_mmio) is read and written through u32 casts on every register
# access (virtio/mmio-modern.c), which x86 performs fine.  afl-cc reorders a
# trailing -fno-sanitize=, so the `undefined` group is spelled out without them.
UB_NO_NULL=bool,builtin,bounds,enum,float-cast-overflow,integer-divide-by-zero,nonnull-attribute,pointer-overflow,return,returns-nonnull-attribute,shift,signed-integer-overflow,unreachable,vla-bound
SAN=$(printf '%s' "$SANITIZER_FLAGS" | sed -E "s/(-fsanitize=([a-z,]*,)?)undefined/\1$UB_NO_NULL/")

SRC="${SRC:-/mayhem}"
cd "$SRC"
OUT="$SRC/mayhem/bin"
OBJ="$SRC/mayhem/build-afl"
H="$SRC/mayhem/harnesses"
mkdir -p "$OUT" "$OBJ"

# 1) upstream build, upstream flags.
make -j"$MAYHEM_JOBS" WERROR=0 lkvm

# Read the object list and the final compile flags from the Makefile itself.
db=$(make -pn WERROR=0 lkvm 2>/dev/null)
var() { printf '%s\n' "$db" | sed -n "s/^$1 :\?= //p" | head -1; }
OBJS=$(var OBJS); OBJS_DYNOPT=$(var OBJS_DYNOPT); OTHEROBJS=$(var OTHEROBJS)
GUEST_OBJS=$(var GUEST_OBJS); LIBS="$(var LIBS) $(var LIBS_DYNOPT)"
KVMTOOLS_VERSION=$(sed -n 's/^KVMTOOLS_VERSION = //p' KVMTOOLS-VERSION-FILE)
UP_CFLAGS=$(var CFLAGS | sed -e "s/\$(KVMTOOLS_VERSION)/$KVMTOOLS_VERSION/" -e 's/\$(ARCH)/x86/' \
	-e 's/ -O2 / /' -e 's/ -g / /' -e 's/ -Werror//')
UP_CFLAGS="$UP_CFLAGS $(var CFLAGS_DYNOPT)"
LIB_OBJS=$(printf '%s\n' $OBJS $OBJS_DYNOPT | grep -vx main.o)

# 2) instrumented, sanitized project objects.
export AFL_QUIET=1
compile_one() {
	o="$1"; src="${o%.o}.c"; dst="$OBJ/$o"
	mkdir -p "$(dirname "$dst")"
	eval "$FUZZ_CC -c $UP_CFLAGS -O1 $SAN $DEBUG_FLAGS -Wno-error \"$src\" -o \"$dst\""
}
export -f compile_one; export FUZZ_CC UP_CFLAGS OBJ SAN
printf '%s\n' $LIB_OBJS | xargs -P"$MAYHEM_JOBS" -I{} bash -c 'compile_one {}'
# One archive per object set: afl-cc caps its argument count. --whole-archive keeps
# lkvm's link semantics (every object in, as the Makefile links them).
rm -f "$OBJ/libkvm.a"
(cd "$OBJ" && ${AR:-ar} rcs libkvm.a $LIB_OBJS)
SAN_OBJS="-Wl,--whole-archive $OBJ/libkvm.a -Wl,--no-whole-archive"

HFLAGS="$UP_CFLAGS -O1 -Wno-missing-prototypes -Wno-missing-declarations"
link_afl() {
	name="$1"; shift
	eval "$FUZZ_CC $HFLAGS $SAN $DEBUG_FLAGS $* \"$SRC/mayhem/lsan_off.c\" \
		$SAN_OBJS $OTHEROBJS $GUEST_OBJS -Wl,--wrap=ioctl $LIBS -o \"$OUT/$name\""
}

# 3) harnesses.
link_afl kvm_disk_image "\"$H/disk_image.c\" \"$H/fake_kvm.c\" \"$H/fake_ioctl.c\""
link_afl kvm_guest_pci  "-DGUEST_TRANSPORT=VIRTIO_PCI \"$H/guest_io.c\" \"$H/fake_kvm.c\" \"$H/fake_ioctl.c\""
link_afl kvm_guest_mmio "-DGUEST_TRANSPORT=VIRTIO_MMIO \"$H/guest_io.c\" \"$H/fake_kvm.c\" \"$H/fake_ioctl.c\""
link_afl kvm_cli_run    "\"$H/cli_run.c\" \"$H/fake_kvm.c\""
link_afl kvm_kernel_load "\"$H/kernel_load.c\" \"$H/fake_kvm.c\" \"$H/fake_ioctl.c\""
link_afl kvm_uip_tx     "\"$H/uip_tx.c\" \"$H/fake_kvm.c\" \"$H/fake_ioctl.c\" -Wl,--wrap=socket,--wrap=connect,--wrap=sendto"

# 4) functional self-test with upstream's normal objects and compiler.
rm -f "$OBJ/libkvm-normal.a"
${AR:-ar} rcs "$OBJ/libkvm-normal.a" $LIB_OBJS
UP_OBJS="-Wl,--whole-archive $OBJ/libkvm-normal.a -Wl,--no-whole-archive"
eval "gcc $HFLAGS -O2 $COVERAGE_FLAGS \"$H/selftest.c\" \"$H/fake_kvm.c\" \"$H/fake_ioctl.c\" \
	$UP_OBJS $OTHEROBJS $GUEST_OBJS -Wl,--wrap=ioctl $LIBS -o \"$OUT/kvmtool_selftest\""
ls -l "$OUT"
