#!/usr/bin/env bash
set -euo pipefail

CONTAINER="${SEC_TEST_CONTAINER:-danmo-sec-postgres-test}"
IMAGE="${SEC_TEST_POSTGRES_IMAGE:-docker.m.daocloud.io/library/postgres:16-alpine}"
PASSWORD="danmo_test_only"

cleanup() {
  podman rm -f "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

podman run --rm -d \
  --name "$CONTAINER" \
  -e POSTGRES_USER=danmo_test \
  -e POSTGRES_PASSWORD="$PASSWORD" \
  -e POSTGRES_DB=danmo_sec_test \
  -p 127.0.0.1::5432 \
  "$IMAGE" >/dev/null

for _ in {1..60}; do
  if podman exec "$CONTAINER" pg_isready -U danmo_test -d danmo_sec_test >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
podman exec "$CONTAINER" pg_isready -U danmo_test -d danmo_sec_test >/dev/null

address="$(podman port "$CONTAINER" 5432/tcp | head -n 1)"
export SEC_TEST_DATABASE_URL="postgres://danmo_test:${PASSWORD}@${address}/danmo_sec_test"
cargo test -p danmo-sec-control --tests