# Helpers for builds/<owner>/<repo>/build.sh. Source it: . "$(dirname "$0")/../../lib.sh"
#
# build.yml runs build.sh inside the upstream checkout, with:
#   VERSION   the version without the v
#   TARGET    the platform, in aqua's names (linux/amd64)
#   OUT_DIR   where the archive goes
# shellcheck shell=bash

: "${VERSION:?}" "${TARGET:?}" "${OUT_DIR:?}"

fail() { echo "::error::$1"; exit 1; }

# Installs upstream's toolchain and makes cargo use it. Some upstreams name a host in the
# channel ("stable-x86_64-pc-windows-gnu"), which only works on that host, so it is cut off.
use_toolchain() {
  local channel=stable
  if [ -f rust-toolchain.toml ]; then
    channel=$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' rust-toolchain.toml)
  elif [ -f rust-toolchain ]; then
    channel=$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' rust-toolchain)
    [ -n "$channel" ] || channel=$(head -n1 rust-toolchain | tr -d ' \r')
  fi
  channel=$(sed -E 's/-(x86_64|aarch64|i686)-.*$//' <<<"$channel")
  [[ "$channel" =~ ^[a-z0-9.-]+$ ]] || fail "can't read the channel of upstream's rust-toolchain"
  rustup toolchain install "$channel" --profile minimal --no-self-update
  export RUSTUP_TOOLCHAIN="$channel"
  rustc --version
}

# The version under [workspace.package] or [package] of ./Cargo.toml must be the one we publish.
check_version() {
  local found
  found=$(awk '/^\[/ { on = ($0 ~ /^\[(workspace\.)?package\]/) } on && /^version *= *"/ { split($0, a, "\""); print a[2]; exit }' Cargo.toml)
  [ "$found" = "$VERSION" ] || fail "Cargo.toml says version ${found:-nothing}, not $VERSION"
}

third_party() { awk 'BEGIN { RS = "" } /\nsource = / { print $0 "\n" }' Cargo.lock; }

# Some upstreams raise the version in Cargo.toml but not in Cargo.lock, and --locked then
# refuses to build. This corrects upstream's own crates in the lockfile, and fails if that
# changes any third-party crate, so what --locked protects still holds.
sync_own_versions() {
  local before after
  before=$(third_party)
  cargo update --workspace
  after=$(third_party)
  diff <(echo "$before") <(echo "$after") || fail "Cargo.lock doesn't match upstream's dependencies"
}

# Applies patches/*.patch next to build.sh. A patch that no longer fits fails the build.
apply_patches() {
  local patch
  for patch in "$1"/patches/*.patch; do
    [ -e "$patch" ] || continue
    echo "applying $(basename "$patch")"
    git apply --verbose "$patch" || fail "$(basename "$patch") no longer applies to $VERSION: update or remove it"
  done
}

# Apple silicon refuses unsigned code. Call it on a program or .app before packing it.
sign_ad_hoc() { codesign --force --deep -s - "$1"; }

# pack <folder> <archive name>: everything in the folder, at the archive's root.
pack() {
  mkdir -p "$OUT_DIR"
  (cd "$1" && tar -czf "$OUT_DIR/$2" -- *)
  tar -tzvf "$OUT_DIR/$2"
}
