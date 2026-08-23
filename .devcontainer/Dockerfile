# The plain Debian devcontainer base (what devcontainers/rust builds on), so we
# don't inherit the rust image's metadata that force-installs VS Code
# extensions (rust-analyzer, CodeLLDB, Even Better TOML).
FROM mcr.microsoft.com/devcontainers/base:bullseye
# Toolchain deps the base image lacks: a C linker for rustc, plus pkg-config /
# OpenSSL headers commonly needed by Rust crates.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# libdav1d: the `image` crate's avif-native feature (AVIF picture decoding)
# pulls in dav1d-sys, which requires libdav1d >= 1.3.0 via pkg-config. Debian
# bullseye only packages 0.7.1, so build the version dav1d-sys itself targets
# from source instead. Static build: it links straight into the adBlock
# binary, so no runtime .so needs to be around afterwards.
ARG DAV1D_VERSION=1.5.0
RUN apt-get update \
    && apt-get install -y --no-install-recommends meson ninja-build nasm git \
    && rm -rf /var/lib/apt/lists/* \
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
# browser-test driver (agent-browser). Installed into the shared cargo paths so
# the cargo-cache volume keeps them, then chowned like the rest of the toolchain.
RUN cargo install --locked cargo-nextest bacon agent-browser \
    && chown -R vscode:vscode /usr/local/cargo

# Chromium for the agent-browser browser test. Chrome for Testing has no arm64
# build, so the test drives this system Chromium at /usr/bin/chromium.
RUN apt-get update \
    && apt-get install -y --no-install-recommends chromium \
    && rm -rf /var/lib/apt/lists/*

# Node.js 24 (Claude Code needs Node). NodeSource's "nodistro" repo works on bullseye.
RUN curl -fsSL https://deb.nodesource.com/setup_24.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g npm@11.16.0 \
    && rm -rf /var/lib/apt/lists/*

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