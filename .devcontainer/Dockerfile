# Everything shared by all projects (Rust, nextest, bacon, agent-browser,
# Chromium, gh, Claude Code, and the shared mounts and env vars) comes from
# devbase; see base/Dockerfile in
# github.com/siammridha/devcontainer-template. Only this project's extras are
# added here.
FROM ghcr.io/siammridha/devbase:latest

# node: tools/convert-ubo-scriptlets.mjs regenerates data/scriptlets/scriptlets.json.
RUN apk add --no-cache nodejs npm
