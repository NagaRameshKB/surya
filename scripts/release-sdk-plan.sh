#!/usr/bin/env bash
# Maps a release-sdk tag to its package directory and PyPI environment, and refuses a tag whose
# version is not the package's own (release-sdk.yml). Prints GitHub step outputs.
#   scripts/release-sdk-plan.sh sdk-py/v0.1.0
set -euo pipefail
tag="${1:?tag}"
root="$(cd "$(dirname "$0")/.." && pwd)"
case "$tag" in
  sdk-py/v*)       dir="sdk/python/surya-sdk"       env="pypi" ;;
  langgraph-py/v*) dir="sdk/python/surya-langgraph" env="pypi-langgraph" ;;
  *) echo "release-sdk: unknown tag $tag" >&2; exit 1 ;;
esac
want="${tag#*/v}"
[[ "$want" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "release-sdk: $tag is not X.Y.Z" >&2; exit 1; }
[[ -f "$root/$dir/pyproject.toml" ]] || { echo "release-sdk: $dir has no pyproject.toml" >&2; exit 1; }
have="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/$dir/pyproject.toml" | head -1)"
[[ "$have" == "$want" ]] || { echo "release-sdk: tag $tag but $dir/pyproject.toml has version $have" >&2; exit 1; }
echo "dir=$dir"
echo "environment=$env"
