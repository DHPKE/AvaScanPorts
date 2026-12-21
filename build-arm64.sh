#!/bin/sh
# Builds avascan-web for 64-bit ARM Debian 13 (arm64, e.g. Raspberry Pi CM4/4/5 with
# Raspberry Pi OS 64-bit) into dist/.
# Runs on Debian 13 amd64 with: gcc-aarch64-linux-gnu, rustup target aarch64-unknown-linux-gnu.
#
# libpcap is compiled here and linked statically, like in build-armv7.sh, so the device
# needs no libpcap package. On arm64 time_t is 64-bit for both Debian and Rust, so no
# header workaround is needed.
set -eu
cd "$(dirname "$0")"
TARGET=aarch64-unknown-linux-gnu
CC=aarch64-linux-gnu-gcc
PCAP_VER=1.10.5
PCAP_SHA256=84fa89ac6d303028c1c5b754abff77224f45eca0a94eb1a34ff0aa9ceece3925  # same as Debian's libpcap_1.10.5.orig.tar.xz
WORK=$PWD/.build-arm64
mkdir -p "$WORK" dist

if [ ! -f "$WORK/pcap/libpcap.a" ]; then
  echo "==> libpcap $PCAP_VER (static)"
  curl -fsSL -o "$WORK/libpcap.tar.xz" "https://www.tcpdump.org/release/libpcap-$PCAP_VER.tar.xz"
  echo "$PCAP_SHA256  $WORK/libpcap.tar.xz" | sha256sum -c --quiet
  rm -rf "$WORK/libpcap-$PCAP_VER" "$WORK/pcap"
  tar -xJf "$WORK/libpcap.tar.xz" -C "$WORK"
  (cd "$WORK/libpcap-$PCAP_VER" &&
    CC=$CC CFLAGS="-O2 -fPIC" ./configure -q --host=aarch64-linux-gnu \
      --disable-shared --disable-dbus --disable-rdma --disable-usb \
      --disable-bluetooth --disable-netmap --without-libnl --without-dpdk >/dev/null &&
    make -s -j"$(nproc)" libpcap.a >/dev/null)
  mkdir -p "$WORK/pcap"
  cp "$WORK/libpcap-$PCAP_VER/libpcap.a" "$WORK/pcap/"
fi

# the header layout Rust expects: 16-byte timeval + caplen + len
printf '#include <pcap/pcap.h>\n_Static_assert(sizeof(struct pcap_pkthdr) == 24, "unexpected pcap_pkthdr layout");\n' |
  $CC -I"$WORK/libpcap-$PCAP_VER" -fsyntax-only -x c -

echo "==> avascan-web"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=$CC
export LIBPCAP_LIBDIR="$WORK/pcap" LIBPCAP_VER=$PCAP_VER
cargo build --release --locked -p avascan-web --target $TARGET
OUT=${CARGO_TARGET_DIR:-target}/$TARGET/release/avascan-web
if aarch64-linux-gnu-readelf -d "$OUT" | grep -q 'libpcap'; then
  echo "libpcap is linked dynamically - expected static" >&2; exit 1
fi
cp "$OUT" dist/avascan-web-arm64
cp linux/avascan-web.service dist/
ls -l dist
