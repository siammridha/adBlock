# syntax=docker/dockerfile:1
# Multi-stage build for adBlock (ad/tracker-blocking proxy, no native deps).
# The build context is pruned by .dockerignore (keeps target/ etc. out of the
# builder and the image). This checkout's own data/certs and data/settings ARE
# included and get baked into the image — see the MITM signing CA note below.

# ---- builder ---------------------------------------------------------------
FROM rust:1-alpine AS builder
WORKDIR /build

# libdav1d: the `image` crate's avif-native feature (AVIF picture decoding)
# pulls in dav1d-sys, which requires libdav1d >= 1.3.0 via pkg-config.
# Alpine doesn't carry it, so build the version dav1d-sys itself targets from
# source instead. Static build: it links straight into the
# adBlock binary below, so the runtime image needs nothing extra for it.
ARG DAV1D_VERSION=1.5.0
RUN apk add --no-cache build-base pkgconf openssl-dev meson ninja nasm git \
    && git clone --depth 1 -b "$DAV1D_VERSION" \
         https://code.videolan.org/videolan/dav1d.git /tmp/dav1d \
    && meson setup --prefix=/usr/local -Ddefault_library=static \
         -Denable_tools=false -Denable_tests=false -Denable_docs=false \
         /tmp/dav1d/build /tmp/dav1d \
    && ninja -C /tmp/dav1d/build install \
    && rm -rf /tmp/dav1d

COPY . .
# Rust links statically on Alpine by default, and a static program can't load
# onnxruntime (the server-side blur's library) at runtime.
ENV RUSTFLAGS="-C target-feature=-crt-static"
# The version the dashboard shows. Without it, the one in Cargo.toml.
ARG ADBLOCK_VERSION
RUN cargo build --release

# ---- LLRT (scriptlet-refresh runtime) --------------------------------------
# The admin UI's "Update from uBO" button and the hourly auto-updater
# regenerate data/scriptlets/scriptlets.json by running tools/convert-ubo-scriptlets.mjs,
# which must *evaluate* uBO's ESM modules — a JS job. We ship AWS LLRT (a ~14 MB
# QuickJS runtime) instead of full Node (~40-150 MB). Arch-matched to the build
# platform. The file must have the SHA-256 below. Another version, set with
# --build-arg LLRT_VERSION=..., is only checked when LLRT_SHA256 is given too.
FROM alpine:3.23 AS llrt
ARG TARGETARCH
ARG LLRT_VERSION=v0.8.1-beta
ARG LLRT_SHA256=
RUN apk add --no-cache curl \
    && case "$TARGETARCH" in \
         arm64) A=arm64; SUM=5291e242e62cf7c1f6f3475166f08fb18d3ada353499552b5d85df676c1b4b8f ;; \
         amd64) A=x64; SUM=06a7d84a4db1bccc9f2d22c60d3a2e9e2edd78f0ca3310e2e2a0e78fb376ee1a ;; \
         *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
       esac \
    && if [ "$LLRT_VERSION" != v0.8.1-beta ]; then SUM=; fi \
    && SUM="${LLRT_SHA256:-$SUM}" \
    && curl -fsSL -o /usr/local/bin/llrt \
         "https://github.com/awslabs/llrt/releases/download/${LLRT_VERSION}/llrt-container-${A}" \
    && if [ -n "$SUM" ]; then echo "$SUM  /usr/local/bin/llrt" | sha256sum -c -; fi \
    && chmod +x /usr/local/bin/llrt

# ---- runtime ---------------------------------------------------------------
FROM alpine:3.23
WORKDIR /app

# ca-certificates: REQUIRED. Upstream TLS verification trusts this store; an
# empty one falls back to the compiled-in Mozilla bundle only (public sites
# work, but any private/corporate CA presents as UnknownIssuer).
# tar: used by the scriptlet updater to unpack the uBO tarball (the download
# itself goes through the proxy's own HTTP client, so no curl is needed here).
# onnxruntime: the library the server-side blur loads its model with (CPU only).
RUN apk add --no-cache ca-certificates tar onnxruntime

COPY --from=builder /build/target/release/adBlock /usr/local/bin/adBlock
# LLRT + the converter script: together they let the scriptlet library be
# refreshed from uBO at runtime, inside the container.
COPY --from=llrt /usr/local/bin/llrt /usr/local/bin/llrt
COPY tools /app/tools
# Ship the pre-generated scriptlet library and the blur model weights so both
# work out of the box. Everything else the proxy persists (blocklists, logs)
# is created at runtime under /app/data. Blocklists download on first start.
COPY data/scriptlets/scriptlets.json /app/data/scriptlets/scriptlets.json
COPY data/blur-model /app/data/blur-model

# Ship this checkout's own settings and CA (dev/test key, not for production
# use) so the image comes up already configured the same way. A named data
# volume inherits these on first run, like the scriptlet library above. The
# admin UI has no settings file (the root owns that knob), so it's placed via
# WEB_SERVER_LISTEN below.
COPY data/certs /app/data/certs
COPY data/settings /app/data/settings
COPY data/blocklists /app/data/blocklists
ENV WEB_SERVER_LISTEN=0.0.0.0:8081

# proxy + admin dashboard.
EXPOSE 8080 8081

# Persist across restarts: blocklists, settings, logs, scriptlets, and managed
# CAs all live under this one data root.
VOLUME ["/app/data"]

# --- MITM signing CA (REQUIRED) --------------------------------------------
# The proxy signs per-host leaf certs with ca_cert/ca_key (default paths
# /app/data/certs/ca-cert.pem, /app/data/certs/ca-key.pem) and REFUSES TO START
# if they're missing — it never generates its own CA. This image ships this
# checkout's own dev/test CA baked in under /app/data/certs, so it's not
# suitable for production use as-is. To use a real signer instead — e.g. a
# step-ca (or other private-PKI) intermediate so forged leaves chain to a root
# your devices already trust — bind-mount over the baked-in files:
#   -v ./ca-cert.pem:/app/data/certs/ca-cert.pem:ro -v ./ca-key.pem:/app/data/certs/ca-key.pem:ro
# (A self-signed root works too — mount it the same way and install it in each
# client's trust store.)

# --- Upstream (egress) trust -----------------------------------------------
# To trust a private/corporate CA on the *upstream* side (fixes UnknownIssuer
# when your network does TLS inspection) — distinct from the MITM CA above —
# mount the PEM and rebuild the store. ENTRYPOINT is "adBlock", so override it
# to get a shell (otherwise the args are passed to adBlock, not run as a command):
#   docker run --entrypoint sh \
#     -v "$(pwd)/corp-ca.crt:/usr/local/share/ca-certificates/corp.crt" ... proxy:latest \
#     -c 'update-ca-certificates && adBlock'
#
# Note: /app/data is a VOLUME. A single-file bind mount at
# /app/data/certs/ca-cert.pem still lands correctly on top of that volume.

# proxy layers each module's settings file under /app/data/settings over that
# module's built-in defaults.
ENTRYPOINT ["adBlock"]
