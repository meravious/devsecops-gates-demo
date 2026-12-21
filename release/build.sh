#!/usr/bin/env bash
# Builds the #614 mock-up release into the folder given as $1 (default: dist).
set -euo pipefail
out="${1:-dist}"
mkdir -p "$out"
for src in release/src/exe/*.c; do
  x86_64-w64-mingw32-gcc -O2 -o "$out/$(basename "$src" .c).exe" "$src"
done
for src in release/src/dll/*.c; do
  x86_64-w64-mingw32-gcc -O2 -shared -o "$out/$(basename "$src" .c).dll" "$src"
done
cp -r release/assets/. "$out/"
