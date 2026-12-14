#!/usr/bin/env bash
# Installs PostgreSQL 18 server binaries and pgvector on an Ubuntu runner, for the throw-away
# test clusters (scripts/pg-test.sh). Used by every workflow that runs DB tests (ci, release),
# so they test against the same server. PGDG apt repository; its signing key is pinned by
# fingerprint.
set -euo pipefail
if ! grep -rqs apt.postgresql.org /etc/apt/sources.list /etc/apt/sources.list.d/; then
  curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc -o /tmp/pgdg.asc
  fpr="$(gpg --show-keys --with-colons /tmp/pgdg.asc | awk -F: '/^fpr/ {print $10; exit}')"
  [ "$fpr" = B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8 ] || { echo "PGDG key fingerprint $fpr"; exit 1; }
  sudo gpg --dearmor -o /usr/share/keyrings/pgdg.gpg /tmp/pgdg.asc
  echo "deb [signed-by=/usr/share/keyrings/pgdg.gpg] https://apt.postgresql.org/pub/repos/apt $(lsb_release -cs)-pgdg main" |
    sudo tee /etc/apt/sources.list.d/pgdg.list
fi
sudo apt-get update
sudo apt-get install -y --no-install-recommends postgresql-18 postgresql-18-pgvector
sudo systemctl stop postgresql || true
test -x /usr/lib/postgresql/18/bin/initdb
