FROM debian:bookworm-slim AS fetch

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates curl unzip tar \
  && rm -rf /var/lib/apt/lists/*

ARG NANOMDM_VERSION=v0.9.0
ARG SCEP_VERSION=v2.3.0
ARG CADDY_VERSION=2.10.2

WORKDIR /src
RUN set -eu \
  && mkdir -p /out \
  && curl -fsSL -o nanomdm.zip "https://github.com/micromdm/nanomdm/releases/download/${NANOMDM_VERSION}/nanomdm-linux-amd64-${NANOMDM_VERSION}.zip" \
  && unzip -q nanomdm.zip -d nanomdm-src \
  && find nanomdm-src -type f -name 'nanomdm-linux-*' -exec cp {} /out/nanomdm \; \
  && curl -fsSL -o scep.zip "https://github.com/micromdm/scep/releases/download/${SCEP_VERSION}/scepserver-linux-amd64-${SCEP_VERSION}.zip" \
  && unzip -q scep.zip -d scep-src \
  && find scep-src -type f -name 'scepserver-linux-*' -exec cp {} /out/scepserver \; \
  && curl -fsSL -o caddy.tar.gz "https://github.com/caddyserver/caddy/releases/download/v${CADDY_VERSION}/caddy_${CADDY_VERSION}_linux_amd64.tar.gz" \
  && tar -C /out -xzf caddy.tar.gz caddy \
  && chmod 755 /out/nanomdm /out/scepserver /out/caddy \
  && test -s /out/nanomdm \
  && test -s /out/scepserver \
  && test -s /out/caddy

FROM golang:1.25-bookworm AS enroll

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal ./internal
COPY cmd/enrollserver ./cmd/enrollserver
COPY cmd/mdmadmin ./cmd/mdmadmin
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o /out/enrollserver ./cmd/enrollserver \
  && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o /out/mdmadmin ./cmd/mdmadmin \
  && test -s /out/enrollserver \
  && test -s /out/mdmadmin

FROM debian:bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates curl \
  && rm -rf /var/lib/apt/lists/* \
  && mkdir -p /var/scep/depot /etc/caddy

COPY --from=fetch /out/nanomdm /usr/local/bin/nanomdm
COPY --from=fetch /out/scepserver /usr/local/bin/scepserver
COPY --from=fetch /out/caddy /usr/local/bin/caddy
COPY --from=enroll /out/enrollserver /usr/local/bin/enrollserver
COPY --from=enroll /out/mdmadmin /usr/local/bin/mdmadmin
COPY Caddyfile /etc/caddy/Caddyfile
COPY start-mdm.sh /start-mdm.sh

RUN chmod 755 /start-mdm.sh /usr/local/bin/nanomdm /usr/local/bin/scepserver /usr/local/bin/caddy /usr/local/bin/enrollserver /usr/local/bin/mdmadmin

EXPOSE 8080
ENTRYPOINT ["/start-mdm.sh"]
