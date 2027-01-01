#!/usr/bin/env bash
# Puts the DwarFS tools on the PATH of the next workflow steps. Some AppImages use this file
# system, and Ubuntu has no package for it.
set -euo pipefail

version=0.15.10
sum=cf90c6fca3b0a069bf5f0a2b66ca613ed78f53f0a9d1bc4a73c08330492cd4b3
name="dwarfs-$version-Linux-x86_64"

cd "$RUNNER_TEMP"
curl -fsSL --retry 4 -o dwarfs.tar.xz "https://github.com/mhx/dwarfs/releases/download/v$version/$name.tar.xz"
echo "$sum  dwarfs.tar.xz" | sha256sum -c -
tar xJf dwarfs.tar.xz
echo "$PWD/$name/bin" >>"$GITHUB_PATH"
