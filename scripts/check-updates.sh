#!/usr/bin/env bash
# Reports pinned components that Dependabot cannot update: the Go toolchain (go.mod `toolchain`
# and the Dockerfile build image tag) and every tool in scripts/tools.lock. Prints one line per
# outdated component and exits 1 if any is behind; exits 2 if a lookup fails (never silently 0).
# Needs network (github.com, proxy.golang.org). `--current` prints the pinned Go versions offline.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root" || exit 2
gomod_go() { sed -n 's/^toolchain //p' go.mod; }
# The build stage's FROM line may carry flags (--platform=...) and a digest; read the tag only.
dockerfile_go() {
  sed -En 's/^FROM[[:space:]]+(--[^[:space:]]+[[:space:]]+)*golang:([0-9]+\.[0-9]+\.[0-9]+)[-@:[:space:]].*/go\2/p' Dockerfile | head -1
}
if [[ "${1:-}" == --current ]]; then
  echo "go.mod $(gomod_go)"; echo "Dockerfile $(dockerfile_go)"; exit 0
fi
behind=0 broken=0
report() { echo "outdated $1: $2 -> $3"; behind=1; }
gh_latest() { # <owner/repo> -> highest stable vX.Y.Z tag (git protocol: no API token or rate limit)
  git ls-remote --tags --refs "https://github.com/$1" |
    sed -n 's#.*refs/tags/\(v[0-9]*\.[0-9]*\.[0-9]*\)$#\1#p' | sort -V | tail -1
}
proxy_latest() { # <package path> -> latest module version (walks up to the module root)
  local p="$1" v
  while [[ "$p" == */* ]]; do
    if v=$(curl -fsSL "https://proxy.golang.org/$(tr 'A-Z' 'a-z' <<<"$p")/@latest" 2>/dev/null | jq -r .Version); then
      [[ -n "$v" && "$v" != null ]] && { echo "$v"; return 0; }
    fi
    p="${p%/*}"
  done
  return 1
}

# Go toolchain: newest stable release vs go.mod and the Dockerfile build image.
# The Go module proxy serves every toolchain as golang.org/toolchain; keep stable go1.X.Y only.
latest_go=$(curl -fsSL https://proxy.golang.org/golang.org/toolchain/@v/list |
  sed -n 's/^v0\.0\.1-\(go[0-9]*\.[0-9]*\.[0-9]*\)\.linux-amd64$/\1/p' | sort -V | tail -1) || latest_go=
if [[ -z "$latest_go" || "$latest_go" == null ]]; then echo "lookup failed: Go releases"; broken=1; else
  cur=$(gomod_go)
  [[ "$cur" == "$latest_go" ]] || report "Go toolchain (go.mod)" "$cur" "$latest_go"
  img=$(dockerfile_go)
  if [[ -z "$img" ]]; then echo "lookup failed: no golang:X.Y.Z FROM line in Dockerfile"; broken=1
  elif [[ "$img" != "$latest_go" ]]; then report "Go build image (Dockerfile)" "$img" "$latest_go"; fi
fi

# scripts/tools.lock
while read -r kind name a b _; do
  case "$kind" in
    bin)
      repo=$(sed -n 's#^https://github.com/\([^/]*/[^/]*\)/releases/.*#\1#p' <<<"$b")
      if ! latest=$(gh_latest "$repo") || [[ -z "$latest" || "$latest" == null ]]; then
        echo "lookup failed: $name ($repo)"; broken=1; continue; fi
      [[ "$latest" == "$a" ]] || report "tool $name" "$a" "$latest" ;;
    go)
      if ! latest=$(proxy_latest "$a"); then echo "lookup failed: $name ($a)"; broken=1; continue; fi
      [[ "$latest" == "$b" ]] || report "tool $name" "$b" "$latest" ;;
  esac
done < <(grep -E '^(bin|go) ' scripts/tools.lock)

(( broken )) && exit 2
(( behind )) && exit 1
echo "all pinned toolchain components are current"
