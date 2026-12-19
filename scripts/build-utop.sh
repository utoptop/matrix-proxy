#!/usr/bin/env bash
set -euo pipefail

# Build one amd64 image via the remote Docker context. Never replace the
# shared latest / 1.0 tags with an amd64-only image by default.
cd "$(dirname "${BASH_SOURCE[0]}")/.."
version=$(awk -F '"' '/^version = / {print $2; exit}' Cargo.toml)
[[ -n "$version" && "${APP_VERSION:-$version}" == "$version" ]] || {
  echo "APP_VERSION must match Cargo.toml ($version)" >&2
  exit 1
}
repo=${DOCKERHUB_REPO:-utoptop/matrix-proxy}
context=${AMD_CONTEXT:-utop}
image=${IMAGE:-$repo:$version-amd64}
args=(--tag "$image")
for tag in ${EXTRA_TAGS:-}; do
  args+=(--tag "$tag")
done
[[ $(docker --context "$context" info --format '{{.Architecture}}') =~ ^(x86_64|amd64)$ ]]
docker --context "$context" buildx build --platform linux/amd64 \
  --build-arg REQUIRE_NATIVE=1 --build-arg "APP_VERSION=$version" \
  --label "org.opencontainers.image.revision=$(git rev-parse HEAD)" \
  "${args[@]}" --push .
docker buildx imagetools inspect "$image"
