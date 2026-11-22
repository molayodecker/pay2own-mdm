#!/bin/sh
# No public port. On Fly this listens on the private network only.
set -eu

: "${DEP_API:?DEP_API is required}"
: "${NANODEP_STORAGE_DSN:?NANODEP_STORAGE_DSN is required}"

private_ip=$(awk '/fly-local-6pn/ {print $1; exit}' /etc/hosts 2>/dev/null || true)
if [ -n "$private_ip" ]; then
  listen="[${private_ip}]:9001"
else
  listen=":9001"
fi

echo "depserver listen ${listen}"
exec /usr/local/bin/depserver \
  -api "$DEP_API" \
  -storage pgsql \
  -storage-dsn "$NANODEP_STORAGE_DSN" \
  -listen "$listen"
