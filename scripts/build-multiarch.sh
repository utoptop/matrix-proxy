#!/usr/bin/env bash
set -euo pipefail

# BuildKit uses the local Docker credentials and sends only Dockerfile inputs
# to the two native workers. No remote source directory or remote login required.
cd "$(dirname "${BASH_SOURCE[0]}")/.."
version=$(awk -F '"' '/^version = / {print $2; exit}' Cargo.toml)
[[ -n "$version" && "${APP_VERSION:-$version}" == "$version" ]] || {
  echo "APP_VERSION must match Cargo.toml ($version)" >&2
  exit 1
}
repo=${DOCKERHUB_REPO:-utoptop/matrix-proxy}
builder=${BUILDER:-hybrid}
arm_context=${ARM_CONTEXT:-desktop-linux}
amd_context=${AMD_CONTEXT:-utop}
tags=${PUBLISH_TAGS-"latest 1.0"}
image="$repo:$version"

[[ $(docker --context "$arm_context" info --format '{{.Architecture}}') =~ ^(aarch64|arm64)$ ]]
[[ $(docker --context "$amd_context" info --format '{{.Architecture}}') =~ ^(x86_64|amd64)$ ]]
docker buildx inspect "$builder" --bootstrap
args=(--builder "$builder" --platform linux/arm64,linux/amd64)
if [[ -n "${CARGO_VENDOR_DIR:-}" ]]; then
  args+=(--build-context "cargo-vendor=$CARGO_VENDOR_DIR")
fi
docker buildx build "${args[@]}" \
  --build-arg REQUIRE_NATIVE=1 --build-arg "APP_VERSION=$version" \
  --build-arg "CARGO_BUILD_JOBS=${LOCAL_CARGO_JOBS:-4}" \
  --label "org.opencontainers.image.revision=$(git rev-parse HEAD)" \
  --tag "$image" --push .

# Resolve the version once. Test and promote the identical immutable index.
digest=$(docker buildx imagetools inspect "$image" --format '{{.Manifest.Digest}}')
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
ref="$repo@$digest"
docker buildx imagetools inspect "$ref" --raw | python3 -c '
import json, sys
platforms = [m.get("platform", {}) for m in json.load(sys.stdin)["manifests"]]
arches = sorted(p["architecture"] for p in platforms if p.get("os") == "linux")
if arches != ["amd64", "arm64"]:
    sys.exit(f"Unexpected Linux architectures {arches}")
print("Verified Linux architectures", *arches)
'

for context in "$arm_context" "$amd_context"; do
  docker --context "$context" pull "$ref"
  run=(docker --context "$context" run --rm --network none --read-only --cap-drop ALL "$ref")
  actual=$("${run[@]}" --version)
  echo "$context $actual"
  [[ "$actual" == "matrix-proxy $version" ]]
  for config in config.example.toml config.https-web.example.toml; do
    "${run[@]}" --check-config --config "/app/$config"
  done
  docker --context "$context" run --rm --network none --read-only --cap-drop ALL \
    --entrypoint /bin/sh "$ref" -ec '
      config=/app/config.https-web.example.toml
      matrix-proxy --config "$config" &
      pid=$!
      for attempt in 1 2 3 4 5; do
        if matrix-proxy --config "$config" --health-check 2>/dev/null; then
          kill -TERM "$pid"
          wait "$pid"
          exit 0
        fi
        sleep 1
      done
      exit 1
    '
done

for tag in $tags; do
  [[ "$tag" != "$version" ]] || continue
  docker buildx imagetools create -t "$repo:$tag" "$ref"
  [[ $(docker buildx imagetools inspect "$repo:$tag" --format '{{.Manifest.Digest}}') == "$digest" ]]
done
echo "Verified $image $digest $tags"
