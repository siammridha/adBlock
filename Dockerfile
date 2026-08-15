# syntax=docker/dockerfile:1
# Multi-stage build for adBlock (ad/tracker-blocking proxy, no native deps).
# The build context is pruned by .dockerignore (keeps target/ etc. out of the
# builder and the image). This checkout's own data/certs and data/settings ARE
# included and get baked into the image — see the MITM signing CA note below.

# ---- builder ---------------------------------------------------------------
FROM rust:1-bookworm AS builder
WORKDIR /build

# libdav1d: the `image` crate's avif-native feature (AVIF picture decoding)
# pulls in dav1d-sys, which requires libdav1d >= 1.3.0 via pkg-config.
# Debian bookworm only packages 1.0.x, so build the version dav1d-sys itself
# targets from source instead. Static build: it links straight into the
# adBlock binary below, so the runtime image needs nothing extra for it.
ARG DAV1D_VERSION=1.5.0
RUN apt-get update && apt-get install -y --no-install-recommends \
      pkg-config meson ninja-build nasm git \
    && rm -rf /var/lib/apt/lists/* \
    && git clone --depth 1 -b "$DAV1D_VERSION" \
         https://code.videolan.org/videolan/dav1d.git /tmp/dav1d \
    && meson setup --prefix=/usr/local -Ddefault_library=static \
         -Denable_tools=false -Denable_tests=false -Denable_docs=false \
         /tmp/dav1d/build /tmp/dav1d \
    && ninja -C /tmp/dav1d/build install \
    && rm -rf /tmp/dav1d

COPY . .
RUN cargo build --release

# ---- LLRT (scriptlet-refresh runtime) --------------------------------------
# The admin UI's "Update from uBO" button and the hourly auto-updater
# regenerate data/scriptlets/scriptlets.json by running tools/convert-ubo-scriptlets.mjs,
# which must *evaluate* uBO's ESM modules — a JS job. We ship AWS LLRT (a ~14 MB
# QuickJS runtime) instead of full Node (~40-150 MB). Arch-matched to the build
# platform; override the pin with --build-arg LLRT_VERSION=...
FROM debian:bookworm-slim AS llrt
ARG TARGETARCH
ARG LLRT_VERSION=v0.8.1-beta
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && case "$TARGETARCH" in \
         arm64) A=arm64 ;; \
         amd64) A=x64 ;; \
         *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
       esac \
    && curl -fsSL -o /usr/local/bin/llrt \
         "https://github.com/awslabs/llrt/releases/download/${LLRT_VERSION}/llrt-container-${A}" \
    && chmod +x /usr/local/bin/llrt \
    && rm -rf /var/lib/apt/lists/*

# ---- runtime ---------------------------------------------------------------
FROM debian:bookworm-slim
WORKDIR /app

# ca-certificates: REQUIRED. Upstream TLS verification trusts this store; an
# empty one falls back to the compiled-in Mozilla bundle only (public sites
# work, but any private/corporate CA presents as UnknownIssuer).
# tar: used by the scriptlet updater to unpack the uBO tarball (the download
# itself goes through the proxy's own HTTP client, so no curl is needed here).
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates tar gzip \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/adBlock /usr/local/bin/adBlock
# LLRT + the converter script: together they let the scriptlet library be
# refreshed from uBO at runtime, inside the container.
COPY --from=llrt /usr/local/bin/llrt /usr/local/bin/llrt
COPY tools /app/tools
# Ship the pre-generated scriptlet library and the blur model weights so both
# work out of the box. Everything else the proxy persists (blocklists, logs)
# is created at runtime under /app/data. Blocklists download on first start.
#
# data/blur-model also carries onnxruntime.so, the shared library the server-
# side blur's model loads at first use. Whatever's in this checkout at build
# time is what ships: a plain CPU build there (the default) needs nothing
# else and is what's baked in above. Dropping an OpenVINO-capable build in
# its place turns on Intel GPU acceleration; a CoreML-capable build turns on
# Apple M1 GPU acceleration — same binary, no rebuild, no code change either
# way, since it's picked up at runtime, not compiled in. CoreML specifically
# can't be reached from inside this (or any) Linux container at all — it
# only works if the adBlock binary runs natively on macOS.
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
