#!/bin/bash
# Builds an Arch Linux package (.pkg.tar.zst) directly from the local checkout
# (e.g. branch dev) without needing Debian or a published GitHub release.
# Run on x86_64 Arch Linux as an ordinary user:
#
#   bash tools/arch/build-local.sh [--install]
#
# Engine archives are cached in <target>/arch/cache and verified by SHA-256
# against the pinned hashes in installer/linux/build-deb.sh.

set -euo pipefail
export LC_ALL=C TZ=UTC
umask 022

ICON_SIZES=(16 22 24 32 48 64 96 128 256 512)

die() {
    printf 'build-local.sh: %s\n' "$1" >&2
    exit 1
}

install_pkg=false
while [ $# -gt 0 ]; do
    case $1 in
    --install | -i) install_pkg=true ;;
    -h | --help)
        printf 'usage: %s [--install]\n' "$0"
        exit 0
        ;;
    *) die "unknown argument $1" ;;
    esac
    shift
done

[ "$(id -u)" -ne 0 ] || die 'do not build as root'
[ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] || die 'needs x86_64 Linux'
if [ -d "$HOME/.cargo/bin" ]; then PATH=$HOME/.cargo/bin:$PATH; fi
for tool in cargo curl git makepkg sha256sum tar unzip; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is missing"
done

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd -- "$repo"

read_pin() {
    sed -n "s/^$1=//p" installer/linux/build-deb.sh | head -n 1
}
SING_BOX_VERSION=$(read_pin SING_BOX_VERSION)
SING_BOX_ARCHIVE_SHA256=$(read_pin SING_BOX_AMD64_ARCHIVE_SHA256)
XRAY_VERSION=$(read_pin XRAY_VERSION)
XRAY_ARCHIVE_SHA256=$(read_pin XRAY_AMD64_ARCHIVE_SHA256)
[ -n "$SING_BOX_VERSION" ] && [ -n "$SING_BOX_ARCHIVE_SHA256" ] || die 'cannot read sing-box pin'
[ -n "$XRAY_VERSION" ] && [ -n "$XRAY_ARCHIVE_SHA256" ] || die 'cannot read Xray pin'

supported_version() {
    sed -n "s/^pub const $1: &str = \"\([^\"]*\)\";.*/\1/p" "$2"
}
[ "$SING_BOX_VERSION" = "$(supported_version SUPPORTED_SING_BOX_VERSION crates/rosetun-engines/src/singbox/version.rs)" ] ||
    die "sing-box $SING_BOX_VERSION differs from SUPPORTED_SING_BOX_VERSION"
[ "$XRAY_VERSION" = "$(supported_version SUPPORTED_XRAY_VERSION crates/rosetun-engines/src/xray/version.rs)" ] ||
    die "Xray $XRAY_VERSION differs from SUPPORTED_XRAY_VERSION"

version=$(awk '
    /^\[/ { section = $0 }
    section == "[workspace.package]" && $1 == "version" { gsub(/"/, "", $3); print $3; exit }
' Cargo.toml)
[ -n "$version" ] || die 'cannot read version from Cargo.toml'
pkgver=${version//-/}
pkgver=${pkgver//./.}
if [[ $version =~ ^([0-9]+\.[0-9]+\.[0-9]+)-(alpha|beta)\.([0-9]+)$ ]]; then
    pkgver="${BASH_REMATCH[1]}${BASH_REMATCH[2]}${BASH_REMATCH[3]}"
fi
git_sha=$(git rev-parse --short HEAD 2>/dev/null || echo local)
pkgver="${pkgver}.g${git_sha}"

target=${CARGO_TARGET_DIR:-$repo/target}
mkdir -p -- "$target"
target=$(cd -- "$target" && pwd -P)
export CARGO_TARGET_DIR=$target
out=$target/arch
cache=$out/cache
mkdir -p -- "$cache"

sha256_of() {
    sha256sum -- "$1" | cut -d' ' -f1
}

fetch() {
    local url=$1 file=$cache/$2 expected=$3 actual
    if [ -f "$file" ] && [ "$(sha256_of "$file")" = "$expected" ]; then
        return
    fi
    rm -f -- "$file" "$file.download"
    curl --fail --silent --show-error --location --proto '=https' --output "$file.download" "$url"
    actual=$(sha256_of "$file.download")
    if [ "$actual" != "$expected" ]; then
        rm -f -- "$file.download"
        die "$url has SHA-256 $actual, expected $expected"
    fi
    mv -- "$file.download" "$file"
}

sing_box_name=sing-box-$SING_BOX_VERSION-linux-amd64
sing_box_archive=$sing_box_name.tar.gz
xray_archive=Xray-$XRAY_VERSION-linux-64.zip
fetch "https://github.com/SagerNet/sing-box/releases/download/v$SING_BOX_VERSION/$sing_box_archive" \
    "$sing_box_archive" "$SING_BOX_ARCHIVE_SHA256"
fetch "https://github.com/XTLS/Xray-core/releases/download/v$XRAY_VERSION/Xray-linux-64.zip" \
    "$xray_archive" "$XRAY_ARCHIVE_SHA256"

export CARGO_PROFILE_RELEASE_STRIP=symbols
export RUSTFLAGS="--remap-path-prefix=$repo=/rosetun --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$target=/target"
# Build CLI in its own run so it does not inherit GUI-only features.
cargo build --release --locked -p rosetun-gui -p rosetun-helper-privileged
cargo build --release --locked -p rosetun-cli

work=$(mktemp -d "$out/build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
stage=$work/stage
mkdir -p "$stage"

place() {
    install -D -m "$1" -- "$2" "$stage/$3"
}

lib=usr/lib/rosetun
licenses=usr/share/licenses/rosetun

for program in rosetun-helper-privileged rosetun-gui rosetun; do
    place 0755 "$target/release/$program" "$lib/$program"
done
tar -xzf "$cache/$sing_box_archive" -C "$work" "$sing_box_name/sing-box" "$sing_box_name/LICENSE"
place 0755 "$work/$sing_box_name/sing-box" "$lib/sing-box"
unzip -q -o "$cache/$xray_archive" xray -d "$work"
place 0755 "$work/xray" "$lib/xray"

mkdir -p "$stage/usr/bin"
ln -s ../lib/rosetun/rosetun "$stage/usr/bin/rosetun"
ln -s ../lib/rosetun/rosetun-helper-privileged "$stage/usr/bin/rosetun-helper-privileged"
ln -s ../lib/rosetun/rosetun-gui "$stage/usr/bin/rosetun-gui"
ln -s ../../share/licenses/rosetun "$stage/$lib/licenses"

place 0644 packaging/linux/rosetun-helper.service usr/lib/systemd/system/rosetun-helper.service
place 0644 packaging/linux/rosetun-lockdown.service usr/lib/systemd/system/rosetun-lockdown.service
place 0644 packaging/linux/rosetun.sysusers usr/lib/sysusers.d/rosetun.conf
place 0644 packaging/linux/io.github.eoftgge.rosetun.policy usr/share/polkit-1/actions/io.github.eoftgge.rosetun.policy
place 0644 packaging/linux/rosetun-engine.rules usr/share/polkit-1/rules.d/50-rosetun-engine.rules
place 0644 packaging/linux/rosetun.desktop usr/share/applications/rosetun.desktop
place 0644 crates/rosetun-gui/assets/icon/rosetun.svg usr/share/icons/hicolor/scalable/apps/rosetun.svg
for size in "${ICON_SIZES[@]}"; do
    place 0644 "packaging/linux/icons/$size.png" "usr/share/icons/hicolor/${size}x$size/apps/rosetun.png"
done

place 0644 LICENSE "$licenses/rosetun.txt"
place 0644 "$work/$sing_box_name/LICENSE" "$licenses/sing-box.txt"
place 0644 installer/third-party/xray-mpl-2.0.txt "$licenses/xray-mpl-2.0.txt"
for font_license in crates/rosetun-gui/assets/fonts/OFL-*.txt; do
    place 0644 "$font_license" "$licenses/${font_license##*/}"
done
place 0644 crates/rosetun-gui/assets/flags/MIT-flag-icons.txt "$licenses/MIT-flag-icons.txt"

asset="rosetun-${pkgver}-local-amd64.tar.gz"
tar -C "$stage" -czf "$work/$asset" usr
hash=$(sha256_of "$work/$asset")

cp packaging/arch/{PKGBUILD,rosetun-bin.install,rosetun-remove.hook,pre-remove.sh} "$work/"
sed -i \
    -e "s/^pkgver=.*/pkgver=$pkgver/" \
    -e 's/^pkgrel=.*/pkgrel=1/' \
    -e "s|^source=(.*|source=('$asset'|" \
    -e "s/^sha256sums=(.*/sha256sums=('$hash'/" \
    "$work/PKGBUILD"

makepkg_args=(-f -s --noconfirm)
if $install_pkg; then
    makepkg_args=(-f -si)
fi
(cd "$work" && PKGDEST="$out" makepkg "${makepkg_args[@]}")

printf 'Built package in %s\n' "$out"
ls -1 "$out"/rosetun-bin-"${pkgver}"-*.pkg.tar.* 2>/dev/null || true
