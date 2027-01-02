#!/usr/bin/env bash
# Build the release image. Suggests the version after the newest one among this
# machine's adblock images, and builds the chosen one into the program.
set -euo pipefail
cd "$(dirname "$0")/.."

last=$(docker image ls adblock --format '{{.Tag}}' |
  { grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' || true; } |
  sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
next=1.0.0
if [ -n "$last" ]; then
  next="${last%.*}.$((${last##*.} + 1))"
fi

echo "Last version: ${last:-none}"
printf 'Version [%s]: ' "$next"
read -r version
version=${version:-$next}

docker build --build-arg "ADBLOCK_VERSION=$version" \
  -t "adblock:$version" -t adblock:latest .
