#!/usr/bin/env bash
# Copyright 2026 Kryptkeeper Authors
# SPDX-License-Identifier: Apache-2.0
#
# W42-01: build tree-sitter grammars as WASI reactor modules for wazero, from
# pinned upstream commits, inside a wasi-sdk image pinned by digest.
#   scripts/codescan/build-grammars.sh <work-dir> <out-dir>
# Sources are cloned into <work-dir>; nothing from them is executed on the host
# (the compiler runs in the container, which has no network).
set -euo pipefail
WORK=${1:?work dir}; OUT=${2:?out dir}
HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=ghcr.io/webassembly/wasi-sdk@sha256:2e4d15f69359d5b2142a17e43d38c1ec9c37fcc79025eedba76ebf6f7085bdb6
ENGINE=${CONTAINER_ENGINE:-podman}
mkdir -p "$WORK" "$OUT"

# repo tag commit
PINS=(
  "tree-sitter v0.27.2 -"
  "tree-sitter-java v0.23.5 -"
  "tree-sitter-python v0.25.0 -"
  "tree-sitter-javascript v0.25.0 -"
  "tree-sitter-typescript v0.23.2 -"
  "tree-sitter-c-sharp v0.24.0 -"
)
PINS_FILE=${PINS_FILE:-$HERE/grammars/pins.txt}
if [ -f "$PINS_FILE" ]; then PINS=(); while IFS= read -r l; do [ -n "$l" ] && PINS+=("$l"); done < "$PINS_FILE"; fi

for p in "${PINS[@]}"; do
  read -r repo tag sha <<<"$p"
  d="$WORK/$repo"
  if [ ! -d "$d" ]; then
    if [ "$sha" != "-" ]; then
      git init -q "$d" && git -C "$d" fetch -q --depth 1 "https://github.com/tree-sitter/$repo.git" "$sha" && git -C "$d" -c advice.detachedHead=false checkout -q FETCH_HEAD
    else
      git -c advice.detachedHead=false clone -q --depth 1 --branch "$tag" "https://github.com/tree-sitter/$repo.git" "$d"
    fi
  fi
  got=$(git -C "$d" rev-parse HEAD)
  if [ "$sha" != "-" ] && [ "$sha" != "$got" ]; then echo "pin mismatch $repo: want $sha got $got" >&2; exit 1; fi
  echo "$repo $tag $got"
done

build() { # name grammar-src-dir symbol
  local name=$1 src=$2 sym=$3 scanner=""
  [ -f "$WORK/$src/scanner.c" ] && scanner="/w/$src/scanner.c"
  "$ENGINE" run --rm --network=none -v "$WORK:/w:ro" -v "$OUT:/o" -v "$HERE/grammars:/s:ro" "$IMAGE" \
    /opt/wasi-sdk/bin/clang --target=wasm32-wasip1 -mexec-model=reactor -O2 -std=c11 \
      -I/w/tree-sitter/lib/include -I/w/tree-sitter/lib/src -I"/w/$src" \
      -DKK_LANGUAGE="$sym" -D_POSIX_C_SOURCE=200112L -D_DEFAULT_SOURCE \
      -Wl,--strip-all -Wl,-z,stack-size=1048576 \
      -o "/o/$name.wasm" /w/tree-sitter/lib/src/lib.c "/w/$src/parser.c" $scanner /s/shim.c
  ls -l "$OUT/$name.wasm" | awk '{print $5, $9}'
}
build java tree-sitter-java/src tree_sitter_java
build python tree-sitter-python/src tree_sitter_python
build javascript tree-sitter-javascript/src tree_sitter_javascript
build typescript tree-sitter-typescript/typescript/src tree_sitter_typescript
build tsx tree-sitter-typescript/tsx/src tree_sitter_tsx
build csharp tree-sitter-c-sharp/src tree_sitter_c_sharp

# Embedded form (W42-04): deterministic gzip and a manifest of the
# uncompressed SHA-256, which CI compares after a rebuild.
( cd "$OUT" && for f in java python javascript typescript tsx csharp; do gzip -9 -n -c "$f.wasm" > "$f.wasm.gz"; done \
  && shasum -a 256 java.wasm python.wasm javascript.wasm typescript.wasm tsx.wasm csharp.wasm > grammars.sha256 )
