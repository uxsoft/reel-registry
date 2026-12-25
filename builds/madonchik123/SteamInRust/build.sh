#!/usr/bin/env bash
# Builds SteamInRust for Linux, which upstream doesn't ship or test yet.
# See builds/lib.sh for the environment.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
. "$here/../../lib.sh"

[ "$TARGET" = linux/amd64 ] || fail "$TARGET isn't supported"

packages=(
  build-essential cmake pkg-config
  libgtk-3-dev libssl-dev libudev-dev libwayland-dev libxkbcommon-dev
  xvfb xauth dbus libgl1-mesa-dri libegl1 libgl1 libxkbcommon-x11-0 libxcursor1 libxi6 libxrandr2 # for the start check
)
sudo apt-get update -q
sudo apt-get install -y -q --no-install-recommends "${packages[@]}"

check_version
apply_patches "$here"
use_toolchain
sync_own_versions # release-please doesn't touch Cargo.lock
cargo build --locked --release -p steam-rs

stage=$(mktemp -d)
install -m755 target/release/steam-rs "$stage/steam-in-rust"
install -m644 LICENSE "$stage/LICENSE"

# Upstream never runs it on Linux, and the scan can't start it without a window. It must
# still be running after 20 seconds. This runner has no libappindicator, like many desktops.
home=$(mktemp -d)
status=0
env -i PATH="$PATH" HOME="$home" LIBGL_ALWAYS_SOFTWARE=1 RUST_BACKTRACE=1 \
  timeout 20 dbus-run-session -- xvfb-run -a -s "-screen 0 1280x800x24" "$stage/steam-in-rust" >"$home/log" 2>&1 || status=$?
cat "$home/log"
[ "$status" = 124 ] || fail "steam-in-rust exited with $status right after it started"
if grep -q "panicked at" "$home/log"; then fail "steam-in-rust panicked"; fi

pack "$stage" "steam-in-rust-$VERSION-linux-x86_64.tar.gz"
