# syntax=docker/dockerfile:1
# The `syntax` line above turns on two BuildKit features used below: cache
# mounts (`--mount=type=cache`), which keep cargo's downloads and build
# output between image rebuilds, and multi-stage builds, which let the dev
# CLIs below compile in a separate stage that runs in parallel with the
# unrelated installs later in this file instead of blocking them.

# The plain Alpine devcontainer base (what devcontainers/rust builds on), so we
# don't inherit the rust image's metadata that force-installs VS Code
# extensions (rust-analyzer, CodeLLDB, Even Better TOML).
FROM mcr.microsoft.com/devcontainers/base:alpine AS base

# Toolchain deps the base image lacks: a C linker for rustc, plus pkg-config /
# OpenSSL headers commonly needed by Rust crates.
RUN apk add --no-cache build-base pkgconf openssl-dev

# libdav1d: the `image` crate's avif-native feature (AVIF picture decoding)
# pulls in dav1d-sys, which requires libdav1d >= 1.3.0 via pkg-config. Alpine's
# repos don't carry a new enough version, so build the version dav1d-sys itself
# targets from source instead. Static build: it links straight into the adBlock
# binary, so no runtime .so needs to be around afterwards.
ARG DAV1D_VERSION=1.5.0
RUN apk add --no-cache meson ninja nasm git \
    && git clone --depth 1 -b "$DAV1D_VERSION" \
         https://code.videolan.org/videolan/dav1d.git /tmp/dav1d \
    && meson setup --prefix=/usr/local -Ddefault_library=static \
         -Denable_tools=false -Denable_tests=false -Denable_docs=false \
         /tmp/dav1d/build /tmp/dav1d \
    && ninja -C /tmp/dav1d/build install \
    && rm -rf /tmp/dav1d

# Rust via rustup, in the same shared paths the official rust image uses (so
# the cargo-cache volume mount in devcontainer.json keeps working).
ENV CARGO_HOME=/usr/local/cargo \
    RUSTUP_HOME=/usr/local/rustup \
    PATH=/usr/local/cargo/bin:$PATH
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --no-modify-path \
        --default-toolchain stable --profile minimal \
        -c rustfmt -c clippy -c rust-src -c rust-analyzer \
    && chown -R vscode:vscode /usr/local/cargo /usr/local/rustup

# Dev CLIs: the test runner (cargo nextest), the file watcher (bacon), and the
# browser-test driver (agent-browser). Built in their own stage (from `base`)
# so BuildKit can run this compile-heavy work in parallel with the unrelated
# installs in the main stage below, instead of making them wait behind it.
#
# `cargo install` with several crates in one command builds them one at a
# time, and even a single crate's own dependency graph often narrows to one
# compileable crate at a time (e.g. everything blocked on a proc-macro crate
# like `serde`/`syn` finishing) - both leave cores idle. Running the three
# installs as separate, concurrent processes gives cargo three independent
# dependency graphs to pull work from at once, so a stall in one doesn't
# stall the others.
#
# Each install gets its own `--target-dir` cache mount rather than sharing
# one: cargo holds an exclusive lock on a target dir while building, so
# concurrent installs sharing one would just serialize behind that lock,
# undoing the point of running them concurrently. The crates.io registry/git
# cache is shared across all three, and persists across future image
# rebuilds too, since cargo already manages safe concurrent access to it and
# a cache mount survives even when the layer using it gets rebuilt.
FROM base AS tools
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/usr/local/cargo-target-nextest \
    --mount=type=cache,target=/usr/local/cargo-target-bacon \
    --mount=type=cache,target=/usr/local/cargo-target-agent-browser \
    cargo install --locked --target-dir /usr/local/cargo-target-nextest cargo-nextest & pid1=$!; \
    cargo install --locked --target-dir /usr/local/cargo-target-bacon bacon & pid2=$!; \
    cargo install --locked --target-dir /usr/local/cargo-target-agent-browser agent-browser & pid3=$!; \
    wait "$pid1" && wait "$pid2" && wait "$pid3"

FROM base

# Chromium for the agent-browser browser test. Chrome for Testing has no arm64
# build, so the test drives this system Chromium at /usr/bin/chromium.
# jq is used below to edit the Claude Code user prefs file (.claude.json).
RUN apk add --no-cache chromium jq

# Node.js 24 (Claude Code needs Node). NodeSource's setup script only supports
# deb/rpm distros, so install straight from Alpine's own repo instead.
RUN apk add --no-cache nodejs npm \
    && npm install -g npm@11.16.0

# Keep ALL Claude state (including what would otherwise be ~/.claude.json) in
# one directory, so a single volume mount persists login + sessions.
ENV CLAUDE_CONFIG_DIR=/home/vscode/.claude

# The native installer is a PER-USER install: it drops the binary in
# ~/.local/bin for whoever runs it. So Claude Code (and the user-scope plugin
# below) are installed as the vscode user, and ~/.local/bin is put on PATH.
# Updates happen via `claude update` / the background auto-updater, NOT apk.
ENV PATH=/home/vscode/.local/bin:$PATH
USER vscode

# Claude Code via Anthropic's native installer. Needs bash + the musl runtime
# deps (libgcc, libstdc++, ripgrep) installed in the first apk layer above.
RUN curl -fsSL https://claude.ai/install.sh | bash

# The rust-analyzer-lsp plugin is user-scope (CLAUDE_CONFIG_DIR), so it's
# installed here as the same vscode user that owns the Claude Code binary.
# ponytail comes from its own marketplace (not the official one above).
RUN claude plugin marketplace add DietrichGebert/ponytail && \
    claude plugin marketplace add anthropics/claude-plugins-official && \
    (claude plugin install ponytail@ponytail || echo "Warning: plugin install failed, continuing build") && \
    (claude plugin install rust-analyzer-lsp@claude-plugins-official || echo "Warning: plugin install failed, continuing build")
# Stop Claude Code from auto-installing its VS Code extension when `claude`
# runs in the integrated terminal. This is a /config toggle, not a
# settings.json field, so it lives in .claude.json instead. Baked into the
# image (not just set live) so it also lands in the fresh claude-config
# volume that gets created for any new clone/rebuild of this devcontainer.
RUN jq '.autoInstallIdeExtension = false' "$CLAUDE_CONFIG_DIR/.claude.json" > /tmp/claude.json.tmp \
    && mv /tmp/claude.json.tmp "$CLAUDE_CONFIG_DIR/.claude.json"

# Statusline badge (context window + rate limit bars), baked in the same way
# for the same reason: settings.json lives on the claude-config volume, so
# this only needs to happen once per fresh volume, not on every rebuild.
RUN jq '.statusLine = {"type": "command", "command": "bash .devcontainer/statusline-command.sh"}' \
      "$CLAUDE_CONFIG_DIR/settings.json" > /tmp/settings.json.tmp \
    && mv /tmp/settings.json.tmp "$CLAUDE_CONFIG_DIR/settings.json"

USER root

# Pull the dev CLIs in from the `tools` stage above. Placed last so that
# everything above (Chromium, Claude Code, its plugins) builds in parallel
# with that stage's compile instead of waiting for it to finish first.
COPY --from=tools --chown=vscode:vscode \
    /usr/local/cargo/bin/cargo-nextest \
    /usr/local/cargo/bin/bacon \
    /usr/local/cargo/bin/agent-browser \
    /usr/local/cargo/bin/
