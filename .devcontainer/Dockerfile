# Everything shared by all projects (Rust, nextest, bacon, agent-browser,
# Chromium, gh, Claude Code, and the shared mounts and env vars) comes from
# devbase; see base/Dockerfile in
# github.com/siammridha/devcontainer-template. Only this project's extras are
# added here.
FROM ghcr.io/siammridha/devbase:latest

# nodejs: runs the scriptlet converter and the tests that check our JavaScript.
# onnxruntime: the library the server-side blur loads its model with.
RUN apk add --no-cache nodejs npm onnxruntime

# The `image` crate's avif-native feature needs libdav1d >= 1.3.0 (via
# dav1d-sys), which Alpine doesn't carry. Built static so it links straight
# into the adBlock binary.
ARG DAV1D_VERSION=1.5.0
RUN apk add --no-cache meson ninja nasm git \
    && git clone --depth 1 -b "$DAV1D_VERSION" \
         https://code.videolan.org/videolan/dav1d.git /tmp/dav1d \
    && meson setup --prefix=/usr/local -Ddefault_library=static \
         -Denable_tools=false -Denable_tests=false -Denable_docs=false \
         /tmp/dav1d/build /tmp/dav1d \
    && ninja -C /tmp/dav1d/build install \
    && rm -rf /tmp/dav1d
