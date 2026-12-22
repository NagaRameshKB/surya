#!/bin/sh
# temporal-namespace (compose, admin-tools image): once the server is healthy, creates SURYA's
# namespace, or sets its retention if it exists, so a changed TEMPORAL_RETENTION applies on the
# next `docker compose up`. Retention is how long Temporal keeps a finished workflow's history.
# It connects with the temporal client certificate over mutual TLS (TEMPORAL_TLS_*).
set -eu
: "${TEMPORAL_ADDRESS:?}" "${TEMPORAL_NAMESPACE:?}" "${TEMPORAL_RETENTION:?}"
case "$TEMPORAL_RETENTION" in
  *[!0-9dhm]* | "" | [dhm]*) echo "temporal-namespace: TEMPORAL_RETENTION '$TEMPORAL_RETENTION' is not a duration like 7d or 72h" >&2; exit 1 ;;
esac
tries="${TEMPORAL_WAIT_TRIES:-60}"
n=0
until temporal operator cluster health >/dev/null 2>&1; do
  n=$((n + 1))
  [ "$n" -lt "$tries" ] || { echo "temporal-namespace: server at $TEMPORAL_ADDRESS not healthy" >&2; exit 1; }
  sleep "${TEMPORAL_WAIT_SECONDS:-2}"
done
if temporal operator namespace describe -n "$TEMPORAL_NAMESPACE" >/dev/null 2>&1; then
  temporal operator namespace update -n "$TEMPORAL_NAMESPACE" --retention "$TEMPORAL_RETENTION"
  echo "temporal-namespace: $TEMPORAL_NAMESPACE exists; retention set to $TEMPORAL_RETENTION"
else
  temporal operator namespace create -n "$TEMPORAL_NAMESPACE" --retention "$TEMPORAL_RETENTION"
  echo "temporal-namespace: created $TEMPORAL_NAMESPACE with retention $TEMPORAL_RETENTION"
fi
