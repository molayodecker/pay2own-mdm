#!/bin/sh
# Public HTTP is Caddy on :8080. SCEP and the enrollment profile stay on
# localhost. NanoMDM's API listens on the Fly private address when that
# address exists.
set -eu

: "${SCEP_CHALLENGE:?SCEP_CHALLENGE is required}"
: "${NANOMDM_API:?NANOMDM_API is required}"
: "${NANOMDM_STORAGE_DSN:?NANOMDM_STORAGE_DSN is required}"

depot=/var/scep/depot
mkdir -p "$depot"

if [ ! -s "$depot/ca.pem" ] || [ ! -s "$depot/ca.key" ]; then
  /usr/local/bin/scepserver ca -init \
    -depot "$depot" \
    -organization "Pay2Own" \
    -country "US" \
    -organizational_unit "SCEP CA" \
    -common_name "MICROMDM SCEP CA" \
    -years 10
fi
chmod 600 "$depot/ca.key" || true

private_ip=$(awk '/fly-local-6pn/ {print $1; exit}' /etc/hosts 2>/dev/null || true)
if [ -n "$private_ip" ]; then
  nanomdm_listen="[${private_ip}]:9000"
  export NANOMDM_UPSTREAM="[${private_ip}]:9000"
else
  nanomdm_listen="127.0.0.1:9000"
  export NANOMDM_UPSTREAM="127.0.0.1:9000"
fi

echo "nanomdm listen ${nanomdm_listen}"

scep_pid=""
nanomdm_pid=""
enroll_pid=""
admin_pid=""
caddy_pid=""

shutdown() {
  [ -n "$caddy_pid" ] && kill "$caddy_pid" 2>/dev/null || true
  [ -n "$admin_pid" ] && kill "$admin_pid" 2>/dev/null || true
  [ -n "$enroll_pid" ] && kill "$enroll_pid" 2>/dev/null || true
  [ -n "$nanomdm_pid" ] && kill "$nanomdm_pid" 2>/dev/null || true
  [ -n "$scep_pid" ] && kill "$scep_pid" 2>/dev/null || true
  wait || true
}
trap shutdown INT TERM

/usr/local/bin/scepserver \
  -depot "$depot" \
  -http-addr "127.0.0.1:8081" \
  -allowrenew 0 \
  -challenge "$SCEP_CHALLENGE" &
scep_pid=$!

# NanoMDM treats these environment variables as extra storage flags.
# Fly secrets use the same names, so drop them before passing the flags.
api=$NANOMDM_API
storage_dsn=$NANOMDM_STORAGE_DSN
unset NANOMDM_API NANOMDM_STORAGE NANOMDM_STORAGE_DSN NANOMDM_CA NANOMDM_LISTEN

/usr/local/bin/nanomdm \
  -ca "$depot/ca.pem" \
  -api "$api" \
  -storage pgsql \
  -storage-dsn "$storage_dsn" \
  -listen "$nanomdm_listen" &
nanomdm_pid=$!

# The enroll server can start before the push certificate is uploaded.
# It reads PUSH_TOPIC when that secret exists, otherwise it reads the
# topic NanoMDM stored in push_certs. NanoMDM v0.9.0 has no GET for that cert.
NANOMDM_STORAGE_DSN="$storage_dsn" /usr/local/bin/enrollserver &
enroll_pid=$!

# The admin UI can start before MDM_ADMIN_PASSWORD is set. Until that
# secret exists, /admin returns 503 and the rest of the stack stays up.
NANOMDM_API="$api" NANOMDM_URL="http://${nanomdm_listen}" NANOMDM_STORAGE_DSN="$storage_dsn" /usr/local/bin/mdmadmin &
admin_pid=$!
unset api storage_dsn

/usr/local/bin/caddy run --config /etc/caddy/Caddyfile --adapter caddyfile &
caddy_pid=$!

while kill -0 "$scep_pid" 2>/dev/null \
  && kill -0 "$nanomdm_pid" 2>/dev/null \
  && kill -0 "$enroll_pid" 2>/dev/null \
  && kill -0 "$admin_pid" 2>/dev/null \
  && kill -0 "$caddy_pid" 2>/dev/null; do
  sleep 2
done

echo "a process exited" >&2
shutdown
exit 1
