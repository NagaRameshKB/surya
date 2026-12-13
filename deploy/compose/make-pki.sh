#!/usr/bin/env bash
# Issues the single-node internal PKI for deploy/compose: a local CA and TLS certificates for
# NATS and PostgreSQL (ECDSA P-256). Run once on the host, as root, from deploy/compose:
#
#   sudo ./make-pki.sh [dir]        # default ./pki
#
# The CA key is written to <dir>/ca.key: move it offline afterwards (docs/runbooks/key-rotation.md).
# Gateways get only ca.crt. The PostgreSQL key is chowned to uid 999 (the image's postgres user).
set -euo pipefail
dir=${1:-./pki}
days=${SURYA_PKI_DAYS:-397}
[[ -e "$dir/ca.crt" ]] && { echo "refusing: $dir/ca.crt exists (rotate with a new dir)" >&2; exit 1; }
umask 077
mkdir -p "$dir/nats" "$dir/postgres"
openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -days "$days" \
  -subj "/CN=surya-compose-ca" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$dir/ca.key" -out "$dir/ca.crt"
for svc in nats postgres; do
  openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -subj "/CN=$svc" \
    -keyout "$dir/$svc/tls.key" -out "$dir/$svc/tls.csr"
  openssl x509 -req -in "$dir/$svc/tls.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -sha256 \
    -days "$days" -out "$dir/$svc/tls.crt" -extfile <(printf '%s\n' \
      "subjectAltName=DNS:$svc" "extendedKeyUsage=serverAuth" "keyUsage=critical,digitalSignature")
  rm -f "$dir/$svc/tls.csr"
done
chmod 0644 "$dir/ca.crt" "$dir/nats/tls.crt" "$dir/postgres/tls.crt"
chmod 0755 "$dir" "$dir/nats" "$dir/postgres"
chmod 0600 "$dir/postgres/tls.key"
chmod 0600 "$dir/nats/tls.key" # the nats image runs as root
if [[ $(id -u) -eq 0 ]]; then chown 999:999 "$dir/postgres/tls.key"; else
  echo "warning: not root; run: sudo chown 999:999 $dir/postgres/tls.key" >&2; fi
echo "issued: $dir/ca.crt, $dir/nats/tls.{crt,key}, $dir/postgres/tls.{crt,key}"
