#!/usr/bin/env bash
# Installs the third-party MCP servers of the compatibility suite into a directory, at the
# versions and hashes locked in test/compat/servers/ (OSS-04). They never ship with SURYA.
#   scripts/compat-servers.sh <empty directory>
# npm install scripts are off, Python packages need a matching hash, and the GitHub server's
# source goes through the Go checksum database.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:?usage: compat-servers.sh <directory>}
mkdir -p "$out/npm"
out=$(cd "$out" && pwd)
src=$PWD/test/compat/servers

cp "$src/package.json" "$src/package-lock.json" "$out/npm/"
(cd "$out/npm" && npm ci --ignore-scripts --no-audit --no-fund --loglevel=error)

python3 -m venv "$out/py"
"$out/py/bin/pip" install --quiet --disable-pip-version-check --require-hashes --only-binary :all: \
  -r "$src/requirements.txt"

(cd "$src/github" && GOFLAGS=-mod=readonly go build -o "$out/github-mcp-server" \
  github.com/github/github-mcp-server/cmd/github-mcp-server)

echo "compat-servers: installed into $out"
