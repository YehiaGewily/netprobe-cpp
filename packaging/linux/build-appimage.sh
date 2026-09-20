#!/usr/bin/env bash
# Build a single-file NetProbe-<version>-x86_64.AppImage from an existing
# Release build. An AppImage is the Linux equivalent of "download and launch":
# one executable file the user marks +x and double-clicks, with GTK3, its
# pixbuf loaders, and every other shared dependency bundled inside. libpcap is
# already statically linked into the binary (see the root CMakeLists), so the
# only things left to bundle are the desktop/GL/GTK runtime libraries.
#
# Run from the repository root after building:
#   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
#   cmake --build build --config Release --parallel
#   ./packaging/linux/build-appimage.sh
#
# Env overrides: BUILD_DIR (default build), OUTPUT_DIR (default package),
# VERSION (default parsed from CMakeLists.txt).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

BUILD_DIR="${BUILD_DIR:-build}"
OUTPUT_DIR="${OUTPUT_DIR:-package}"
if [ -z "${VERSION:-}" ]; then
  # Single source of truth: project(NetProbe VERSION x.y.z ...) in CMakeLists.
  VERSION="$(sed -n 's/^project(NetProbe VERSION \([0-9.]*\).*/\1/p' CMakeLists.txt)"
fi
if [ -z "$VERSION" ]; then
  echo "error: could not determine version (set VERSION=...)" >&2
  exit 1
fi

netprobe_bin="$BUILD_DIR/NetProbe"
cli_bin="$BUILD_DIR/netprobe-cli"
for f in "$netprobe_bin" "$cli_bin"; do
  [ -x "$f" ] || { echo "error: $f not found -- build Release first" >&2; exit 1; }
done

echo "==> Staging AppDir for NetProbe $VERSION"
appdir="$BUILD_DIR/AppDir"
rm -rf "$appdir"
mkdir -p "$appdir/usr/bin"

# Binary + data live together in usr/bin so core::resource() finds data/
# next to the executable (the same "ZIP layout" candidate it uses on Windows).
cp "$netprobe_bin" "$cli_bin" "$appdir/usr/bin/"
cp -r data "$appdir/usr/bin/data"
# Keep the GeoIP downloads a developer may have in data/ out of the image.
find "$appdir/usr/bin/data" -type f \( -name '*.mmdb' -o -name '*.tar.gz' \) -delete
cp LICENSE THIRD_PARTY_LICENSES.md packaging/README.md "$appdir/usr/bin/" 2>/dev/null || true

echo "==> Fetching linuxdeploy + GTK plugin"
tools_dir="$BUILD_DIR/appimage-tools"
mkdir -p "$tools_dir"
fetch() { # url dest
  if [ ! -x "$2" ]; then
    curl -fsSL "$1" -o "$2"
    chmod +x "$2"
  fi
}
fetch "https://github.com/linuxdeploy/linuxdeploy/releases/download/continuous/linuxdeploy-x86_64.AppImage" \
      "$tools_dir/linuxdeploy-x86_64.AppImage"
fetch "https://raw.githubusercontent.com/linuxdeploy/linuxdeploy-plugin-gtk/master/linuxdeploy-plugin-gtk.sh" \
      "$tools_dir/linuxdeploy-plugin-gtk.sh"

# CI runners are often containers without FUSE; --appimage-extract-and-run lets
# the linuxdeploy AppImage run anyway. Harmless on machines that do have FUSE.
export APPIMAGE_EXTRACT_AND_RUN=1
# The GTK plugin must be discoverable on PATH under its exact name.
export PATH="$tools_dir:$PATH"
export DEPLOY_GTK_VERSION=3

# linuxdeploy rejects icons larger than 512x512, so we ship a pre-sized 256x256
# copy of resources/netprobe-icon.png (the source is 1024x1024) rather than
# depend on ImageMagick being present on the build machine.
echo "==> Running linuxdeploy"
mkdir -p "$OUTPUT_DIR"
out="$OUTPUT_DIR/NetProbe-$VERSION-Linux-x86_64.AppImage"
rm -f "$out"

# OUTPUT sets the AppImage filename; VERSION embeds it in metadata.
OUTPUT="$out" VERSION="$VERSION" \
  "$tools_dir/linuxdeploy-x86_64.AppImage" \
    --appdir "$appdir" \
    --executable "$appdir/usr/bin/NetProbe" \
    --executable "$appdir/usr/bin/netprobe-cli" \
    --desktop-file packaging/linux/netprobe.desktop \
    --icon-file resources/netprobe-icon-256.png \
    --icon-filename netprobe \
    --plugin gtk \
    --output appimage

echo "==> Built $out"
