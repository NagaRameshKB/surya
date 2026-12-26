#!/bin/sh
# SURYA quick start: DEVELOPMENT ONLY (docs/runbooks/quickstart.md). Needs Docker and a POSIX
# shell (Linux, macOS, WSL2). Every key, certificate and password it uses is generated on this
# machine, marked as development material, and refused by production gateways.
#
#   deploy/quickstart/quickstart.sh up      # build or pull, generate, start; prints the console URL
#   deploy/quickstart/quickstart.sh demo    # the scripted walkthrough (add --auto to self-approve)
#   deploy/quickstart/quickstart.sh down    # stop, delete volumes and every generated file
#   deploy/quickstart/quickstart.sh token agent  # print a token for an outside agent (surya-sdk)
#   deploy/quickstart/quickstart.sh trust   # optional: trust the name-constrained development CA
#   deploy/quickstart/quickstart.sh compose logs surya-agentgw   # any docker compose command
#
# Secrets go from the generated directory to `docker compose` through this shell's environment
# only; nothing is written to an .env file.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
qs="$root/deploy/compose/.quickstart"
SURYA_REGISTRY=${SURYA_REGISTRY:-localhost/surya}
SURYA_VERSION=${SURYA_VERSION:-dev}
export SURYA_REGISTRY SURYA_VERSION

compose() {
  docker compose -p surya-quickstart --project-directory "$qs" \
    -f "$root/deploy/compose/compose.yaml" -f "$root/deploy/compose/compose.quickstart.yaml" "$@"
}
# surya runs the operator CLI with the repository and the quick-start directory mounted.
surya() {
  docker run --rm --user 0:0 --network none -v "$root:/src:ro" -v "$qs:/q" "$SURYA_REGISTRY/surya:$SURYA_VERSION" "$@"
}
load_env() {
  eval "$(surya dev env --dir /q)"
  # The gateways trust the development CA (Dex, demo services). To add a real model, point
  # SURYA_CA_BUNDLE at a bundle of public roots plus that CA (docs/runbooks/quickstart.md).
  SURYA_CA_BUNDLE="${SURYA_CA_BUNDLE:-$qs/pki/ca.crt}"
  export SURYA_CA_BUNDLE
}
images() {
  for bin in surya surya-gw surya-agentgw surya-demo; do
    if [ "$SURYA_VERSION" = dev ]; then
      docker image inspect "$SURYA_REGISTRY/$bin:dev" >/dev/null 2>&1 ||
        docker build -q --build-arg BIN="$bin" -t "$SURYA_REGISTRY/$bin:dev" "$root" >/dev/null
    else
      docker pull -q "$SURYA_REGISTRY/$bin:$SURYA_VERSION" >/dev/null
    fi
  done
}

up() {
  start=$(date +%s)
  echo "SURYA quick start: development keys and certificates only; never use this for real work."
  images
  if [ ! -f "$qs/pki/ca.crt" ]; then
    mkdir -p "$qs"
    surya dev init --src /src/deploy --out /q
  fi
  load_env
  compose up -d --wait postgres
  compose up -d nats temporal-namespace
  compose run --rm migrate >/dev/null
  compose run --rm quickstart-seed
  compose up -d dex demo-llm demo-mcp surya-gw surya-agentgw
  i=0
  until compose run --rm quickstart-demo tls check --required --ca /q/pki/ca.crt \
    https://surya-agentgw:8444 https://dex.localhost:5556 >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -lt 90 ] || { echo "the gateways did not come up; see: docker compose -p surya-quickstart logs" >&2; exit 1; }
    sleep 2
  done
  surya dev users --dir /q
  cat <<MSG

Ready in $(($(date +%s) - start)) s. Open https://dex.localhost:5556/dex/healthz and then
https://localhost:8444/console/ and accept the development certificate warning for each
(or run "make quickstart-trust" first). Sign in with a user above, then run "make quickstart-demo".
MSG
}

demo() {
  load_env
  compose run --rm quickstart-demo dev walkthrough --dir /q "$@"
}

# token prints a quick-start user's ID token, valid at both gateways for an hour, for a client
# outside SURYA: SURYA_TOKEN=$(deploy/quickstart/quickstart.sh token agent).
token() {
  load_env
  compose run --rm -T quickstart-demo dev token --dir /q "$@"
}

down() {
  if [ -f "$qs/pki/ca.crt" ]; then
    load_env
    compose --profile tools down -v --remove-orphans
    untrust
    surya dev clean --dir /q
  fi
  rmdir "$qs" 2>/dev/null || true
  echo "quick start removed"
}

ca_name=surya-quickstart-dev-ca
trust() {
  [ -f "$qs/pki/ca.crt" ] || { echo "run up first" >&2; exit 1; }
  echo "Trusting the development CA ($qs/pki/ca.crt). It is name-constrained to localhost and"
  echo "the quick start's service names, so it cannot vouch for any other site. Needs sudo."
  case "$(uname -s)" in
    Darwin) sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$qs/pki/ca.crt" ;;
    Linux) sudo cp "$qs/pki/ca.crt" "/usr/local/share/ca-certificates/$ca_name.crt" && sudo update-ca-certificates >/dev/null ;;
    *) echo "trust it by hand: $qs/pki/ca.crt" ;;
  esac
}
untrust() {
  case "$(uname -s)" in
    Darwin) sudo -n security delete-certificate -c surya-dev-ca /Library/Keychains/System.keychain 2>/dev/null || true ;;
    Linux) if [ -f "/usr/local/share/ca-certificates/$ca_name.crt" ]; then
        sudo rm -f "/usr/local/share/ca-certificates/$ca_name.crt" && sudo update-ca-certificates --fresh >/dev/null
      fi ;;
  esac
}

cmd=${1:-up}
[ $# -gt 0 ] && shift
case "$cmd" in
  up) up ;;
  demo) demo "$@" ;;
  token) token "$@" ;;
  down) down ;;
  trust) trust ;;
  compose) load_env; compose "$@" ;;
  *) echo "usage: $0 up|demo|token|down|trust|compose <args>" >&2; exit 2 ;;
esac
