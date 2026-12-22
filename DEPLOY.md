# Pay2Own MDM on Fly

NanoMDM, SCEP, and nanodep for the Pay2Own iPhone stack. This follows the backend app `pay2own`: region `iad`, Debian bookworm, an entrypoint script, secrets outside the image, and Postgres on the existing cluster `pay2own-db` (`flyio/postgres-flex:18.1`, primary in `iad`).

Nothing in this runbook has been run against Fly or `pay2own-db`. Stop at the approval gate below.

## Apps

| App | Config | What it runs | Reachable as |
| --- | --- | --- | --- |
| `pay2own-mdm` | `fly.toml` | NanoMDM v0.9.0 on port 9000, SCEP v2.3.0 on `127.0.0.1:8081`, enroll server on `127.0.0.1:8082`, MDM admin on `127.0.0.1:8083`, Caddy on 8080 | Public `https://mdm.pay2own.app`. API only at `pay2own-mdm.internal:9000` |
| `pay2own-dep` | `fly.dep.toml` | nanodep v0.7.0 depserver on port 9001 | `pay2own-dep.internal:9001` only. No public service |

Caddy is the only published port. It proxies `/admin` to the MDM admin, `/mdm/enroll` to the enroll server, `/mdm` and `/version` to NanoMDM, and `/scep` to SCEP, and answers 404 for `/v1/` and every other path. `/` redirects to `/admin`. SCEP, the enroll server, and the admin are bound to localhost, so they are not on the private network except through Caddy. NanoMDM binds to the machine's `fly-local-6pn` address, which is what `pay2own-mdm.internal` and `fly proxy` use.

The SCEP depot is the Fly volume `scep_depot` mounted at `/var/scep/depot`. The first boot runs `scepserver ca -init` when `ca.pem` or `ca.key` is missing. Later deploys keep that CA. Deleting the volume means every enrolled iPhone must enroll again.

`pay2own-mdm` uses 512 MB because the first boot generates a 4096-bit CA. The backend leaves machine size at the Fly default. `pay2own-dep` uses 256 MB. Both stay running (`auto_stop_machines` is off on the public app; the DEP app has no public service to scale it to zero).

## Files

| File | Role |
| --- | --- |
| `Dockerfile` | Linux amd64 image: NanoMDM v0.9.0, scepserver v2.3.0, Caddy 2.10.2, enroll server, MDM admin |
| `Dockerfile.dep` | Linux amd64 image: depserver v0.7.0 |
| `start-mdm.sh` | Creates the CA on an empty volume, then supervises SCEP, NanoMDM, the enroll server, the MDM admin, and Caddy |
| `start-dep.sh` | Starts depserver on the private address |
| `Caddyfile` | Public routes and the `/v1/` block |
| `fly.toml` | `pay2own-mdm` service, health check, volume |
| `fly.dep.toml` | `pay2own-dep`, private only |
| `schema/nanomdm.sql` | Official NanoMDM v0.9.0 Postgres schema |
| `schema/nanodep.sql` | Official nanodep v0.7.0 Postgres schema |
| `cmd/enrollprofile` | Go command that writes `enroll.mobileconfig` for `https://mdm.pay2own.app` |
| `cmd/enrollserver` | Serves that same profile at `/mdm/enroll` |
| `cmd/mdmadmin` | Password-protected device list and read-only MDM commands at `/admin` |
| `.dockerignore` | Keeps keys, `mdm.env`, the depot, and local binaries out of the image |

Local `mdm.env` values stay on the Mac. Production gets new random values.

## Approval gate

Do not run these until you explicitly approve them. They create production apps, write secrets, or change `pay2own-db`:

- `fly apps create`
- `fly volumes create`
- `fly postgres attach`
- `fly secrets set`
- `psql` against `pay2own-db`
- `fly deploy`
- `fly certs add`

`fly postgres attach` prints a database URL. Send that output to a file and delete the file. Do not paste it into chat, a commit, or a log.

## 1. Create the apps and the volume

```sh
cd ~/Sites/pay2own-mdm
fly apps create pay2own-mdm
fly apps create pay2own-dep
fly volumes create scep_depot --region iad --size 1 -a pay2own-mdm
```

One gigabyte is the smallest Fly volume. The depot only holds the CA.

## 2. Create the databases

Attach creates a database, a user, and a secret. `--superuser=false` keeps that user off the backend database. The backend itself was attached with Fly's default superuser; these apps do not need that.

```sh
umask 077
fly postgres attach pay2own-db -a pay2own-mdm \
  --database-name nanomdm \
  --database-user nanomdm \
  --variable-name NANOMDM_STORAGE_DSN \
  --superuser=false \
  --yes > /tmp/pay2own-mdm-attach.txt

fly postgres attach pay2own-db -a pay2own-dep \
  --database-name nanodep \
  --database-user nanodep \
  --variable-name NANODEP_STORAGE_DSN \
  --superuser=false \
  --yes > /tmp/pay2own-dep-attach.txt
```

Keep those two files until the schema load finishes. They contain passwords. Force `sslmode=require` before deploy. The hostname inside the URL should be `pay2own-db.internal`.

```sh
set +x
rewrite() {
  app="$1"
  name="$2"
  file="$3"
  dsn=$(sed -n "s/.*${name}=//p" "$file" | head -n 1 | tr -d '[:space:]')
  case "$dsn" in
    postgres://*) ;;
    *) echo "could not read ${name}; left ${file} in place" >&2; return 1 ;;
  esac
  case "$dsn" in
    *sslmode=*) dsn=$(printf '%s' "$dsn" | sed 's/sslmode=[^&]*/sslmode=require/') ;;
    *\?*) dsn="${dsn}&sslmode=require" ;;
    *) dsn="${dsn}?sslmode=require" ;;
  esac
  fly secrets set -a "$app" "${name}=${dsn}" >/dev/null
  unset dsn
}
rewrite pay2own-mdm NANOMDM_STORAGE_DSN /tmp/pay2own-mdm-attach.txt
rewrite pay2own-dep NANODEP_STORAGE_DSN /tmp/pay2own-dep-attach.txt
```

## 3. Generate the API secrets

New values, not the ones in local `mdm.env`. `fly secrets set` does not print the value when stdout is discarded.

```sh
set +x
fly secrets set -a pay2own-mdm \
  "NANOMDM_API=$(openssl rand -hex 24)" \
  "SCEP_CHALLENGE=$(openssl rand -hex 16)" \
  "MDM_ADMIN_PASSWORD=$(openssl rand -hex 16)" >/dev/null

fly secrets set -a pay2own-dep \
  "DEP_API=$(openssl rand -hex 24)" >/dev/null
```

## 4. Load the schemas

`pay2own-db.internal` is only reachable inside Fly. Open a local proxy, then load the official schema for each version. The proxy stays in another terminal.

```sh
fly proxy 15432:5432 -a pay2own-db
```

In a second terminal, point the attach-file URL at the proxy. Do not echo it.

```sh
set +x
load_schema() {
  file="$1"
  sql="$2"
  name="$3"
  dsn=$(sed -n "s/.*${name}=//p" "$file" | head -n 1 | tr -d '[:space:]')
  dsn=$(printf '%s' "$dsn" | sed -E 's#@[^/]+/#@127.0.0.1:15432/#; s/sslmode=[^&]*/sslmode=require/')
  psql "$dsn" -v ON_ERROR_STOP=1 -f "$sql"
  unset dsn
}
load_schema /tmp/pay2own-mdm-attach.txt schema/nanomdm.sql NANOMDM_STORAGE_DSN
load_schema /tmp/pay2own-dep-attach.txt schema/nanodep.sql NANODEP_STORAGE_DSN
rm -P /tmp/pay2own-mdm-attach.txt /tmp/pay2own-dep-attach.txt
```

If an attach file is already gone, use `fly postgres connect -a pay2own-db`, then `\c nanomdm` and `\i schema/nanomdm.sql` as the database owner. Do the same for `schema/nanodep.sql` and the `nanodep` database.

Expected result: `\dt` in `nanomdm` lists `devices`, `push_certs`, and `commands`. `\dt` in `nanodep` lists `dep_names`.

## 5. Deploy

```sh
cd ~/Sites/pay2own-mdm
fly deploy -a pay2own-mdm
fly deploy -a pay2own-dep -c fly.dep.toml
fly scale count 1 -a pay2own-dep
```

`pay2own-dep` has no `[http_service]`, so confirm it did not gain a public service:

```sh
fly status -a pay2own-dep
fly ips list -a pay2own-dep
```

There should be no public address you intend to put in DNS. Machines in the same org still reach `pay2own-dep.internal:9001`.

## 6. DNS and the certificate

Same sequence as the backend hostname. Addresses change, so read them instead of copying the backend's.

```sh
fly ips list -a pay2own-mdm
```

Create DNS-only records for `mdm.pay2own.app`. Do not proxy them. Use the A and AAAA values from `fly ips list`.

```sh
fly certs add mdm.pay2own.app -a pay2own-mdm
fly certs check mdm.pay2own.app -a pay2own-mdm
```

`Status = Issued` means Let's Encrypt finished.

## 7. Health checks

Public:

```sh
curl -s -o /dev/null -w "%{http_code}\n" https://mdm.pay2own.app/version
curl -s -o /dev/null -w "%{http_code}\n" "https://mdm.pay2own.app/scep?operation=GetCACaps"
curl -s -o /dev/null -w "%{http_code}\n" https://mdm.pay2own.app/v1/pushcert
```

Expected: `200`, `200`, `404`. `/version` also returns `{"version":"v0.9.0"}`. GetCACaps returns capability names such as `SHA-256` and `AES`. `/mdm/enroll` stays unavailable until the push certificate in step 8 is uploaded. `https://mdm.pay2own.app/admin` is the operator UI. It needs `MDM_ADMIN_PASSWORD`. Until that secret exists, `/admin` returns 503 and the rest of the stack stays up.

Private API, from a laptop, through the WireGuard proxy. This is not a public route.

```sh
fly proxy 9000:9000 -a pay2own-mdm
```

```sh
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:9000/version
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:9000/v1/pushcert
```

Expected: `200`, then `401` before the certificate is uploaded. `401` means the private listener is up and still requires the API key.

## 8. Upload the push certificate

Use the existing `push/push.pem` and `push/push.key`. Do this through `fly proxy 9000:9000 -a pay2own-mdm`, not through `https://mdm.pay2own.app`. Read `NANOMDM_API` into a variable and do not print it.

```sh
set +x
api=$(fly ssh console -a pay2own-mdm -C 'printenv NANOMDM_API')
cat push/push.pem push/push.key | curl -sS -T - -u "nanomdm:${api}" \
  -o /tmp/pushcert-result.json -w "%{http_code}\n" \
  http://127.0.0.1:9000/v1/pushcert
unset api
```

Expected status `200`. The JSON contains `topic` and `not_after`. The topic should be:

```text
com.apple.mgmt.External.0590c93e-4d6c-4c74-8349-e3243d0bde53
```

That topic is the public UID on the certificate. The key never goes in the response. Delete `/tmp/pushcert-result.json` after you have copied the topic down if you do not want it sitting in `/tmp`.

The enroll server reads that topic from the `push_certs` row NanoMDM stored. NanoMDM v0.9.0 has no GET for `/v1/pushcert`. `PUSH_TOPIC` is optional. An existing deploy does not need a new secret for this upgrade. After the certificate is uploaded:

```sh
curl -s -o /dev/null -w "%{http_code} %{content_type}\n" -X POST https://mdm.pay2own.app/mdm/enroll
```

Expected: `200 application/x-apple-aspen-config`. Do not print that body; it contains the SCEP challenge.

## 9. Load a fresh Apple Business token

The local `.p7m` was encrypted to the key pair in the local nanodep database. Production generates a new key pair, so Apple Business Manager must issue a new token. Do not reuse the old file.

Proxy the private port:

```sh
fly proxy 9001:9001 -a pay2own-dep
```

```sh
set +x
dep=$(fly ssh console -a pay2own-dep -C 'printenv DEP_API')
curl -sS -u "depserver:${dep}" \
  -o /tmp/pay2own-dep.pem \
  "http://127.0.0.1:9001/v1/tokenpki/pay2own?cn=pay2own&validity_days=3650"
openssl x509 -in /tmp/pay2own-dep.pem -noout -subject
unset dep
```

Upload `/tmp/pay2own-dep.pem` in Apple Business Manager as the MDM server public key, then download the new `.p7m`. Upload that file and discard the output:

```sh
set +x
dep=$(fly ssh console -a pay2own-dep -C 'printenv DEP_API')
curl -sS -o /dev/null -w "%{http_code}\n" \
  -T ~/Downloads/Pay2Own_Token_*.p7m \
  -u "depserver:${dep}" \
  http://127.0.0.1:9001/v1/tokenpki/pay2own
unset dep
rm ~/Downloads/Pay2Own_Token_*.p7m /tmp/pay2own-dep.pem
```

Expected status `200` or `204`. A `400` or `500` means the token does not match this server's key. Stop and do not retry.

Check the account:

```sh
cd ~/Sites/pay2own-mdm
set +x
export BASE_URL=http://127.0.0.1:9001
export APIKEY="$(fly ssh console -a pay2own-dep -C 'printenv DEP_API')"
export DEP_NAME=pay2own
./nanodep/tools/dep-account-detail.sh
unset APIKEY
```

Expected JSON includes `"server_name":"Pay2Own"`, `"org_name":"Instaclean, Inc"`, and `"org_id":"83407709"`.

## 10. Enrollment profile

Remove the old Pay2Own profile on the test iPhone first (Settings, General, VPN & Device Management). Enroll once, after `mdm.pay2own.app` is issued and the checks above pass.

```sh
set +x
export SCEP_CHALLENGE="$(fly ssh console -a pay2own-mdm -C 'printenv SCEP_CHALLENGE')"
go run ./cmd/enrollprofile -topic-file /tmp/pushcert-result.json -o enroll.mobileconfig
unset SCEP_CHALLENGE
```

`enroll.mobileconfig` is gitignored. It contains the production SCEP challenge. AirDrop or email it to the test iPhone, install it, then delete the local copy when you are done with it. The profile uses `https://mdm.pay2own.app/scep` and `https://mdm.pay2own.app/mdm`. Automated Device Enrollment downloads the same profile from `https://mdm.pay2own.app/mdm/enroll`. That URL accepts `GET` and `POST`.

## 11. Backups

Do these before renewing the push certificate and after the first production CA is created. Encrypt the results. Do not commit them.

CA and push key, from a trusted Mac:

```sh
umask 077
fly ssh console -a pay2own-mdm -C 'tar -C /var/scep -cf - depot' > /tmp/scep-depot.tar
# push/push.key and push/push.pem are the local copies of the APNs key.
# Keep them with the depot tar. Encrypt, then delete the plaintext tar.
rm -P /tmp/scep-depot.tar
```

Databases, through the same `fly proxy 15432:5432 -a pay2own-db` used above:

```sh
pg_dump --no-owner --no-privileges "$NANOMDM_STORAGE_DSN" > nanomdm.sql
pg_dump --no-owner --no-privileges "$NANODEP_STORAGE_DSN" > nanodep.sql
```

Those dumps contain the push private key and the Apple Business tokens. Encrypt them and delete the plaintext, the same way as the local backup.

A local encrypted copy of the pre-production keys, depot, `mdm.env`, and both local databases is `~/Desktop/pay2own-mdm-keys-2026-11-22.zip.gpg`, with a second copy in iCloud Drive. Decrypt with:

```sh
gpg -d -o pay2own-mdm-keys.zip ~/Desktop/pay2own-mdm-keys-2026-11-22.zip.gpg
```

## Local image test

This does not touch Fly. It builds the amd64 images and runs them against throwaway databases on the Mac.

```sh
docker build --platform linux/amd64 -t pay2own-mdm:test .
docker build --platform linux/amd64 -f Dockerfile.dep -t pay2own-dep:test .
```

`/version` on port 8080 should return 200. `http://127.0.0.1:8080/v1/pushcert` should return 404. Inside the container, `http://127.0.0.1:9000/v1/pushcert` should return 401. The image must start without `PUSH_TOPIC` and without `MDM_ADMIN_PASSWORD`. Before a push certificate is uploaded, `POST http://127.0.0.1:8080/mdm/enroll` returns 503. After the certificate is uploaded, that same POST returns `200 application/x-apple-aspen-config`. Authenticated GET to `/v1/pushcert` still does not return the stored topic. Without `MDM_ADMIN_PASSWORD`, `GET http://127.0.0.1:8080/admin` returns 503.
