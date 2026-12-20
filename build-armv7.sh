#!/bin/sh
# Builds avascan-web for 32-bit ARM Debian 13 (armhf, e.g. the AMX Enzo) into dist/.
# Runs on Debian 13 amd64 with: gcc-arm-linux-gnueabihf, rustup target armv7-unknown-linux-gnueabihf.
#
# Why libpcap is built here: Debian 13 armhf uses a 64-bit time_t (the "t64"
# packages), while Rust's libc crate uses the 32-bit layout on this target. The
# packet headers of Debian's libpcap then do not match and capture crashes. So
# libpcap is compiled with the 32-bit layout and linked statically, which also
# means the device needs no libpcap package.
set -eu
cd "$(dirname "$0")"
TARGET=armv7-unknown-linux-gnueabihf
CC=arm-linux-gnueabihf-gcc
PCAP_VER=1.10.5
PCAP_SHA256=84fa89ac6d303028c1c5b754abff77224f45eca0a94eb1a34ff0aa9ceece3925  # same as Debian's libpcap_1.10.5.orig.tar.xz
WORK=$PWD/.build
mkdir -p "$WORK" dist

if [ ! -f "$WORK/pcap/libpcap.a" ]; then
  echo "==> libpcap $PCAP_VER (static, 32-bit time_t)"
  curl -fsSL -o "$WORK/libpcap.tar.xz" "https://www.tcpdump.org/release/libpcap-$PCAP_VER.tar.xz"
  echo "$PCAP_SHA256  $WORK/libpcap.tar.xz" | sha256sum -c --quiet
  rm -rf "$WORK/libpcap-$PCAP_VER" "$WORK/pcap"
  tar -xJf "$WORK/libpcap.tar.xz" -C "$WORK"
  (cd "$WORK/libpcap-$PCAP_VER" &&
    CC=$CC CFLAGS="-O2 -U_TIME_BITS -fPIC" ./configure -q --host=arm-linux-gnueabihf \
      --disable-shared --disable-dbus --disable-rdma --disable-usb \
      --disable-bluetooth --disable-netmap --without-libnl --without-dpdk >/dev/null &&
    make -s -j"$(nproc)" libpcap.a >/dev/null)
  mkdir -p "$WORK/pcap"
  cp "$WORK/libpcap-$PCAP_VER/libpcap.a" "$WORK/pcap/"
fi

# the header layout Rust expects: 8-byte timeval + caplen + len
printf '#include <pcap/pcap.h>\n_Static_assert(sizeof(struct pcap_pkthdr) == 16, "pcap_pkthdr must use 32-bit time_t");\n' |
  $CC -U_TIME_BITS -I"$WORK/libpcap-$PCAP_VER" -fsyntax-only -x c -

echo "==> avascan-web"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=$CC
export LIBPCAP_LIBDIR="$WORK/pcap" LIBPCAP_VER=$PCAP_VER
cargo build --release --locked -p avascan-web --target $TARGET
OUT=${CARGO_TARGET_DIR:-target}/$TARGET/release/avascan-web
if arm-linux-gnueabihf-readelf -d "$OUT" | grep -q 'libpcap'; then
  echo "libpcap is linked dynamically - expected static" >&2; exit 1
fi
cp "$OUT" dist/avascan-web-armv7
cp linux/avascan-web.service dist/
ls -l dist
