#!/usr/bin/env bash
# Installs the pinned toolchain from scripts/tools.lock into ./.bin (linux/amd64).
# Air-gap: set TOOLS_MIRROR=file:///path/to/mirror to fetch the same files offline.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
bin="${TOOLS_BIN:-$root/.bin}"
mkdir -p "$bin"
lock="${TOOLS_LOCK:-$root/scripts/tools.lock}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

have() { [[ -x "$bin/$1" && -f "$bin/.$1.version" && "$(cat "$bin/.$1.version")" == "$2" ]]; }

while read -r kind name a b c d; do
  [[ -z "${kind:-}" || "$kind" == \#* ]] && continue
  case "$kind" in
    bin)
      ver="$a" url="$b" sum="$c" member="${d:-}"
      have "$name" "$ver" && continue
      [[ -n "${TOOLS_MIRROR:-}" ]] && url="${TOOLS_MIRROR%/}/$(basename "$url")"
      echo "install $name $ver"
      curl -sSfL --retry 3 -o "$tmp/dl" "$url"
      echo "$sum  $tmp/dl" | sha256sum -c --quiet - || { echo "CHECKSUM MISMATCH for $name" >&2; exit 1; }
      if [[ -n "$member" ]]; then
        tar -xzf "$tmp/dl" -C "$tmp" "$member"
        src="$tmp/$member"
      else
        src="$tmp/dl"
      fi
      install -m 0755 "$src" "$bin/$name"
      echo "$ver" > "$bin/.$name.version"
      ;;
    go)
      # Stamp includes the Go toolchain: analysers must be built with the module's Go version.
      pkg="$a" ver="$b@$(go env GOVERSION)"
      have "$name" "$ver" && continue
      echo "install $name $ver"
      GOBIN="$bin" GOTOOLCHAIN="$(go env GOVERSION)" go install "$pkg@$b"
      echo "$ver" > "$bin/.$name.version"
      ;;
    *) echo "unknown kind $kind in tools.lock" >&2; exit 1 ;;
  esac
done < "$lock"
echo "tools: all pinned versions verified in $bin"
