#!/bin/sh
# Fetch prebuilt static QEMU user-mode interpreters for the Android app.
#
# Android devices have no apt and no /usr/bin/qemu-*, so the APK has to carry
# the interpreters itself.  A QEMU binary must be STATIC and built for the
# HOST architecture (it runs on the phone and emulates a guest ISA).  We take
# the official Debian qemu-user-static packages, verify a pinned SHA256, and
# keep only the handful of interpreters each host actually needs.
#
# The layout written to $OUT matches what install_qemu() looks for at runtime:
#   $OUT/<host>/qemu-<name>-static   (host = aarch64 | x86_64 | ...)
# BinaryInstaller copies <host>/* to <workspace>/bin/ on the device.
#
# armhf is natively compatible with aarch64 and x86 with x86_64, so those two
# hosts are not bundled by default.  To add a host, extend the fetch_one calls
# below with the Debian arch, its pinned sha256 and the interpreters to keep.
#
# Usage: fetch-qemu-static.sh [output_dir]   (default: <repo>/output/qemu)
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${1:-"$ROOT/output/qemu"}

VERSION='7.2+dfsg-7+deb12u18+b3'
BASE='https://deb.debian.org/debian/pool/main/q/qemu'

# Pinned sha256 of the two Debian bookworm qemu-user-static .deb files.
SHA_ARM64='e420c417c12b42ca774795b62888d5388da0e08c1ef263dea1490e5ce4e32a0b'
SHA_AMD64='c3e3ba2bd87f8c5b9a5da5ef21b5a3b82d7c63b89dd448d9ddaa4eabc5b6e402'

# A stamp makes repeated builds a no-op (mirrors make's incremental targets).
STAMP="$OUT/.stamp"
WANT="version=$VERSION host=aarch64:x86_64,i386,riscv64 host=x86_64:aarch64,arm,riscv64"
if [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$WANT" ]; then
    echo "[qemu] interpreters already staged in $OUT"
    exit 0
fi

command -v curl >/dev/null 2>&1 || { echo "[qemu] curl not found" >&2; exit 1; }
command -v ar >/dev/null 2>&1 || { echo "[qemu] ar (binutils) not found" >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "[qemu] tar not found" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# fetch_one <host-dir> <debian-arch> <sha256> <qemu-name>...
fetch_one() {
    host=$1; debarch=$2; expect=$3; shift 3
    deb="$tmp/$debarch.deb"
    echo "[qemu] fetching qemu-user-static $debarch ($VERSION)"
    curl -fsSL --retry 3 --connect-timeout 20 --max-time 600 \
        "$BASE/qemu-user-static_${VERSION}_${debarch}.deb" -o "$deb"

    got=$(sha256sum "$deb" | cut -d' ' -f1)
    if [ "$got" != "$expect" ]; then
        echo "[qemu] checksum mismatch for $debarch: got $got, want $expect" >&2
        exit 1
    fi

    xdir="$tmp/x-$debarch"
    mkdir -p "$xdir"
    (cd "$xdir" && ar x "$deb")
    found_data=0
    for data in "$xdir"/data.tar.*; do
        [ -f "$data" ] || continue
        found_data=1
        # Extract only the static interpreters; the package ships dozens.
        tar xf "$data" -C "$xdir" --wildcards '*/qemu-*-static' 2>/dev/null || \
            tar xf "$data" -C "$xdir"
        break
    done
    [ "$found_data" = 1 ] || { echo "[qemu] no data.tar in $debarch package" >&2; exit 1; }

    mkdir -p "$OUT/$host"
    for name in "$@"; do
        bin=$(find "$xdir" -type f -name "$name" -print 2>/dev/null | head -n 1)
        [ -n "$bin" ] || { echo "[qemu] $name missing from $debarch package" >&2; exit 1; }
        cp "$bin" "$OUT/$host/$name"
        chmod 755 "$OUT/$host/$name"
        echo "[qemu]   $host/$name ($(du -h "$OUT/$host/$name" | cut -f1))"
    done

    # Ship the package's copyright/licence text with the binaries. QEMU is
    # GPL-2.0/LGPL-2.1 and redistribution must carry its licence notice.
    cr=$(find "$xdir" -type f -path '*qemu-user-static/copyright' -print 2>/dev/null | head -n 1)
    if [ -n "$cr" ] && [ ! -f "$OUT/COPYRIGHT.qemu" ]; then
        cp "$cr" "$OUT/COPYRIGHT.qemu"
        chmod 644 "$OUT/COPYRIGHT.qemu"
    fi
}

rm -rf "$OUT/aarch64" "$OUT/x86_64"
mkdir -p "$OUT"

# aarch64 phone -> emulate x86_64 / x86 / riscv64 (armhf runs natively).
fetch_one aarch64 arm64 "$SHA_ARM64" \
    qemu-x86_64-static qemu-i386-static qemu-riscv64-static
# x86_64 tablet/emulator -> emulate aarch64 / armhf / riscv64 (x86 runs natively).
fetch_one x86_64 amd64 "$SHA_AMD64" \
    qemu-aarch64-static qemu-arm-static qemu-riscv64-static

printf '%s\n' "$WANT" > "$STAMP"
echo "[qemu] staged static interpreters in $OUT"
