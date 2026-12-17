#!/usr/bin/env bash
# Issues the single-node internal PKI for deploy/compose: a local CA, server certificates for
# NATS, PostgreSQL, Temporal and the Ollama TLS relay (ollama-tls), and client certificates that
# identify surya-gw and surya-agentgw to NATS, Temporal and the relay (ECDSA P-256). Run once on the host, as root, from
# deploy/compose:
#
#   sudo ./make-pki.sh [dir]        # default ./pki
#
# The CA key is written to <dir>/ca.key: move it offline afterwards (docs/runbooks/key-rotation.md).
# NATS maps a client to its permissions by the certificate subject (config/nats.conf), and
# Temporal refuses clients without a certificate from this CA, so nothing else on the data
# network can use either. Key owners: PostgreSQL uid 999, Temporal uid 1000, gateways 65532.
set -euo pipefail
dir=${1:-./pki}
days=${SURYA_PKI_DAYS:-397}
[[ -e "$dir/ca.crt" ]] && { echo "refusing: $dir/ca.crt exists (rotate with a new dir)" >&2; exit 1; }
umask 077
mkdir -p "$dir"
openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -days "$days" \
  -subj "/CN=surya-compose-ca" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$dir/ca.key" -out "$dir/ca.crt"

# issue <subdir> <common name> <extendedKeyUsage> [subjectAltName]
issue() {
  local sub=$1 cn=$2 eku=$3 san=${4:-}
  mkdir -p "$dir/$sub"
  openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -subj "/CN=$cn" \
    -keyout "$dir/$sub/tls.key" -out "$dir/$sub/tls.csr"
  openssl x509 -req -in "$dir/$sub/tls.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -sha256 \
    -days "$days" -out "$dir/$sub/tls.crt" -extfile <(printf '%s\n' ${san:+"subjectAltName=$san"} \
      "extendedKeyUsage=$eku" "keyUsage=critical,digitalSignature")
  rm -f "$dir/$sub/tls.csr"
  chmod 0755 "$dir/$sub"
  chmod 0644 "$dir/$sub/tls.crt"
  chmod 0600 "$dir/$sub/tls.key"
}
issue nats nats serverAuth DNS:nats
issue postgres postgres serverAuth DNS:postgres
# Temporal services also call each other (and the frontend) with this certificate.
issue temporal temporal serverAuth,clientAuth DNS:temporal
# The Ollama TLS relay (surya tls-relay); the gateways reach it as ollama.models.svc.
issue ollama-tls ollama-tls serverAuth DNS:ollama.models.svc
issue surya-gw surya-gw clientAuth
issue surya-agentgw surya-agentgw clientAuth
chmod 0644 "$dir/ca.crt"
chmod 0755 "$dir"
own() { if [[ $(id -u) -eq 0 ]]; then chown "$1" "$2"; else
  echo "warning: not root; run: sudo chown $1 $2" >&2; fi; }
own 999:999 "$dir/postgres/tls.key"   # the postgres image's user
own 1000:1000 "$dir/temporal/tls.key" # the temporal image's user
own 65532:65532 "$dir/ollama-tls/tls.key"
own 65532:65532 "$dir/surya-gw/tls.key"
own 65532:65532 "$dir/surya-agentgw/tls.key"
# nats/tls.key stays root-owned: the nats image runs as root.
echo "issued: $dir/ca.crt and tls.{crt,key} for nats, postgres, temporal, ollama-tls, surya-gw, surya-agentgw"
