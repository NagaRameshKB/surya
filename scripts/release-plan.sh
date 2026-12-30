#!/usr/bin/env bash
# Decides whether the release workflow publishes, and the version. Prints GitHub step outputs:
#   release=true|false, version=vX.Y.Z, reason=...
# EVENT=push + REF=refs/tags/vX.Y.Z      -> release that tag
# EVENT=workflow_dispatch + INPUT_VERSION -> release a new tag at HEAD (must not exist yet)
# EVENT=push + REF=refs/heads/main        -> automatic patch release, only when a Dependabot
#                                           change landed since the last vX.Y.Z tag, and never
#                                           while a prepared release (docs/releases/) has no tag
set -euo pipefail
semver='^v[0-9]+\.[0-9]+\.[0-9]+$'
out() { echo "release=$1"; echo "version=${2:-}"; echo "reason=$3"; exit 0; }
case "${EVENT:-}" in
  workflow_dispatch)
    [[ "${INPUT_VERSION:-}" =~ $semver ]] || { echo "version must be vX.Y.Z" >&2; exit 1; }
    git rev-parse -q --verify "refs/tags/$INPUT_VERSION" >/dev/null && { echo "$INPUT_VERSION exists" >&2; exit 1; }
    out true "$INPUT_VERSION" "manual" ;;
  push)
    if [[ "${REF:-}" == refs/tags/* ]]; then
      v="${REF#refs/tags/}"
      [[ "$v" =~ $semver ]] || out false "" "tag $v is not vX.Y.Z"
      out true "$v" "tag pushed"
    fi
    [[ "${REF:-}" == refs/heads/main ]] || out false "" "not main"
    # No pipes here: head and grep -q exit early, and pipefail then reports git's SIGPIPE as "no".
    tags=$(git tag --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname)
    last=${tags%%$'\n'*}
    [[ -n "$last" ]] || out false "" "no release yet: cut the first one by hand (workflow_dispatch)"
    # Notes for a version that has no tag yet: that release is being prepared, and its content is
    # already on main. A patch release now would publish it under the wrong number.
    for f in docs/releases/v*.md; do
      v=$(basename "$f" .md)
      [[ "$v" =~ $semver ]] || continue
      git rev-parse -q --verify "refs/tags/$v" >/dev/null || out false "" "$v is prepared but not released: release it by hand"
    done
    [[ -n "$(git log -1 --format=%h --author='^dependabot\[bot\] <' "$last..HEAD")" ]] ||
      out false "" "no dependency update since $last"
    IFS=. read -r ma mi pa <<<"${last#v}"
    out true "v$ma.$mi.$((pa + 1))" "automatic patch release: dependency updates since $last" ;;
  *) out false "" "event ${EVENT:-none}" ;;
esac
