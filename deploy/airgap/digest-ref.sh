#!/usr/bin/env bash
# Prints an image reference pinned by digest with its tag removed: name@sha256:... .
# skopeo refuses a reference that carries both a tag and a digest (compose pins images as
# name:tag@digest, so Dependabot can read the version); the digest alone names the image.
# Usage: digest-ref.sh <ref>   e.g. docker.io/nats:2.15.3-alpine@sha256:... -> docker.io/nats@sha256:...
set -euo pipefail
ref="${1:?usage: digest-ref.sh <ref>}"
[[ "$ref" == *@sha256:* ]] || { echo "image $ref is not pinned by digest" >&2; exit 1; }
name="${ref%@*}" digest="${ref#*@}"
last="${name##*/}"
if [[ "$name" == */* ]]; then dir="${name%/*}/"; else dir=""; fi
echo "${dir}${last%%:*}@${digest}"
