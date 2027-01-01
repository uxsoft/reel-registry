#!/usr/bin/env bash
# The scan's smoke test: installs one version with mise, the way a user would, and checks
# that the program fits this system. Runs in bare containers and on macOS (see scan.yml).
#
#   smoke.sh install   needs REGISTRY_DIR, ALIAS, VERSION, PLATFORM, SHA256. Doesn't run the app.
#   smoke.sh start     needs REGISTRY_DIR, ALIAS, PROGRAM. Runs the app if VERSION_ARGS is set
#                      ([scan] version_args in reel.toml). DEB_PROGRAM is reel.toml's [linux.deb]
#                      program, COMMAND_FILE and COMMAND_PROGRAM its [macos.command], and
#                      APPLE_TEAM the team that must have signed the macOS app.
set -euo pipefail

MISE_VERSION=v2026.12.17
work="${RUNNER_TEMP:-/tmp}/smoke"
export MISE_DATA_DIR="$work/data" MISE_CACHE_DIR="$work/cache" MISE_CONFIG_DIR="$work/config" MISE_STATE_DIR="$work/state"
export MISE_TRUSTED_CONFIG_PATHS="$work" MISE_YES=1 PATH="$work/bin:$PATH"

fail() { echo "::error::$1"; exit 1; }

install_mise() {
  local target sum
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) target=linux-x64 sum=ac8c8d3859655706a4c3961d36371f81f6fed945150c87162c17050894783db8 ;;
    Linux-aarch64) target=linux-arm64 sum=c1a0fa92aa8002c79511d26115eefe2663451b315323ba7107631e388d30f9ec ;;
    Darwin-arm64) target=macos-arm64 sum=0beedeccef5323c789b13b4c814148f1ddef2f854a70fbaac8513ca513693335 ;;
    *) fail "no mise for this system" ;;
  esac
  mkdir -p "$work/bin"
  curl -fsSL --retry 4 -o "$work/bin/mise" "https://github.com/jdx/mise/releases/download/$MISE_VERSION/mise-$MISE_VERSION-$target"
  if command -v sha256sum >/dev/null; then
    echo "$sum  $work/bin/mise" | sha256sum -c -
  else
    echo "$sum  $work/bin/mise" | shasum -a 256 -c -
  fi
  chmod +x "$work/bin/mise"
}

# The libraries every desktop has. Bundled or unusual ones must come with the app.
install_libraries() {
  if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    local gtk=libgtk-3-0 alsa=libasound2
    apt-get update -q
    # The names since Ubuntu 24.04.
    if apt-cache show libasound2t64 >/dev/null 2>&1; then gtk=libgtk-3-0t64 alsa=libasound2t64; fi
    apt-get install -y -q --no-install-recommends ca-certificates curl "$gtk" libnss3 "$alsa" libgbm1 libegl1 \
      libgl1 libxkbcommon0 libxkbcommon-x11-0 libxcb1 libwayland-client0 libwayland-egl1 libfontconfig1 libdbus-1-3 libvulkan1 >/dev/null
  elif command -v pacman >/dev/null; then
    pacman -Syu --noconfirm --needed ca-certificates curl gtk3 nss alsa-lib mesa libglvnd libxkbcommon libxkbcommon-x11 \
      libxcb wayland fontconfig dbus vulkan-icd-loader >/dev/null
  fi
}

install() {
  if [ "$(uname -s)" = Linux ]; then install_libraries; fi
  install_mise
  mkdir -p "$work/project" "$MISE_CONFIG_DIR"
  cd "$work/project"
  export MISE_AQUA_REGISTRIES="file://$REGISTRY_DIR"
  printf '[settings]\nlockfile = true\n\n[tools]\n"aqua:%s" = "%s"\n' "$ALIAS" "$VERSION" >mise.toml
  : >mise.lock
  mise install

  # mise must have downloaded the very file that was scanned.
  local target
  case "$PLATFORM" in
    linux/amd64) target=linux-x64 ;;
    linux/arm64) target=linux-arm64 ;;
    darwin/arm64) target=macos-arm64 ;;
  esac
  local locked
  locked=$(awk -v section="\"platforms.$target\"]" 'index($0, "[") == 1 { on = index($0, section) } on && $1 == "checksum" { gsub(/"/, "", $3); print $3 }' mise.lock)
  [ "$locked" = "sha256:$SHA256" ] || fail "mise installed ${locked:-an unknown file}, but the scan checked sha256:$SHA256"
  echo "mise installed the scanned archive"
}

# The ELF machine field: 3e00 is x86_64, b700 is aarch64.
elf_machine() { od -An -tx1 -j18 -N2 "$1" | tr -d ' \n'; }
is_elf() { [ "$(head -c4 "$1" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ]; }

# With ARCH_ONLY it doesn't look for libraries.
check_linux() {
  local want=3e00 count=0 file out
  if [ "$(uname -m)" = aarch64 ]; then want=b700; fi
  while IFS= read -r -d '' file; do
    is_elf "$file" || continue
    count=$((count + 1))
    [ "$(elf_machine "$file")" = "$want" ] || fail "$file is for another architecture"
    if [ -n "${ARCH_ONLY:-}" ]; then continue; fi
    out=$(ldd "$file" 2>&1 || true)
    if grep -E "version \`.*' not found" <<<"$out"; then fail "$file needs a newer system library"; fi
    if grep "not found" <<<"$out"; then
      if [ -n "${MISSING_IS_FATAL:-}" ]; then fail "$file needs a library that this system doesn't have"; fi
      echo "::warning::$file needs libraries that this container lacks"
    fi
  done < <(find "$1" -type f \( -perm -u+x -o -name '*.so*' \) -print0)
  [ "$count" -gt 0 ] || fail "no program found"
  echo "$count program files fit this system"
}

is_appimage() { [ "$(od -An -tx1 -j8 -N3 "$1" | tr -d ' \n')" = 414902 ]; }

# An AppImage's own program is static, so ldd says nothing about it. This checks its contents.
# What it needs from the system besides install_libraries is in reel's README.
check_appimage() {
  rm -rf "$work/appimage"
  mkdir "$work/appimage"
  (cd "$work/appimage" && "$1" --appimage-extract >/dev/null)
  # One with its own glibc uses none of the system's libraries, and ldd would mix the two up. So
  # only starting it shows that it works.
  if [ -n "$(find "$work/appimage" -name 'ld-linux-*.so.*' -print -quit)" ]; then
    [ -n "${VERSION_ARGS:-}" ] || fail "an AppImage with its own glibc needs [scan] version_args in reel.toml"
    ARCH_ONLY=1 check_linux "$work/appimage"
    return
  fi
  if command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends libwebkit2gtk-4.1-0 \
      libgstreamer1.0-0 libgstreamer-plugins-base1.0-0 >/dev/null
  else
    pacman -S --noconfirm --needed webkit2gtk-4.1 gstreamer gst-plugins-base-libs >/dev/null
  fi
  local libraries
  libraries=$(find "$work/appimage" -name '*.so*' -printf '%h\n' | sort -u | paste -sd:)
  LD_LIBRARY_PATH="$libraries" MISSING_IS_FATAL=1 check_linux "$work/appimage"
}

# When a recipe renames the program, mise puts a link with the new name next to it, inside the
# .app. The bundle's signature doesn't allow added files, so check a copy without that link.
check_signature() {
  local signed="$1"
  local -a team=()
  if [[ "$1" == *.app/Contents/MacOS/* ]]; then
    signed="$work/signed.app"
    rm -rf "$signed"
    cp -R "${1%/Contents/MacOS/*}" "$signed"
    if [ -L "$1" ]; then rm "$signed/Contents/MacOS/$(basename "$1")"; fi
  fi
  if [ -n "${APPLE_TEAM:-}" ]; then
    team=(--deep --strict "-R=anchor apple generic and certificate leaf[subject.OU] = \"$APPLE_TEAM\"")
  fi
  codesign --verify ${team[@]+"${team[@]}"} "$signed" || fail "macOS refuses the program's signature"
  if [ -n "${APPLE_TEAM:-}" ]; then echo "signed by Apple's team $APPLE_TEAM"; fi
}

# mise can't unpack a .deb, so reel does that after the install. This does the same.
# shellcheck disable=SC2153 # PROGRAM comes from the environment
unpack_deb() {
  mkdir "$1/deb"
  if command -v dpkg-deb >/dev/null; then
    dpkg-deb --fsys-tarfile "$1/$PROGRAM" | tar -x --no-same-owner -C "$1/deb"
  else
    bsdtar -xOf "$1/$PROGRAM" 'data.tar*' | bsdtar -x --no-same-owner -C "$1/deb" -f -
  fi
  ln -sfn "deb/$DEB_PROGRAM" "$1/$PROGRAM"
}

# mise's link leads to the app, and reel replaces it with a script. This does the same.
write_command() {
  [ -L "$1/$COMMAND_FILE" ] || fail "mise made no link $COMMAND_FILE"
  rm "$1/$COMMAND_FILE"
  printf '#!/bin/sh\nexec "%s" "$@"\n' "$1/$COMMAND_PROGRAM" >"$1/$COMMAND_FILE"
  chmod +x "$1/$COMMAND_FILE"
}

start() {
  cd "$work/project"
  export MISE_AQUA_REGISTRIES="file://$REGISTRY_DIR"
  local dir program
  dir=$(mise where "aqua:$ALIAS")
  if [ "$(uname -s)" = Linux ] && [ -n "${DEB_PROGRAM:-}" ]; then unpack_deb "$dir"; fi
  if [ "$(uname -s)" = Darwin ] && [ -n "${COMMAND_FILE:-}" ]; then write_command "$dir"; fi
  program=$(mise which "$PROGRAM")
  echo "program: $program"
  if [ "$(uname -s)" = Linux ] && is_appimage "$program"; then
    check_appimage "$program"
    export APPIMAGE_EXTRACT_AND_RUN=1 # the containers have no FUSE
  elif [ "$(uname -s)" = Linux ]; then
    check_linux "$dir"
  else
    local binary="$program"
    if [ -n "${COMMAND_FILE:-}" ]; then binary="$dir/$COMMAND_PROGRAM"; fi
    lipo -archs "$binary" | grep -qw arm64 || fail "the program has no arm64 code"
    check_signature "$binary"
  fi
  if [ -z "${VERSION_ARGS:-}" ]; then
    echo "reel.toml has no [scan] version_args, so the program isn't started"
    return
  fi
  local -a args
  read -ra args <<<"$VERSION_ARGS"
  local -a limit=(timeout 60)
  if ! command -v timeout >/dev/null; then limit=(perl -e 'alarm 60; exec @ARGV or die "cannot run: $!\n"'); fi
  "${limit[@]}" "$program" "${args[@]}" || fail "$PROGRAM $VERSION_ARGS failed"
}

case "${1:-}" in
  install | start) "$1" ;;
  *) echo "usage: $0 install|start" >&2; exit 2 ;;
esac
