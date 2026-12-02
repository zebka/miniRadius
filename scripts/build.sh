#!/bin/sh
# Build the image for PLATFORMS (default: the primary target, linux/arm64).
#
#   ./scripts/build.sh                      # arm64, loaded into docker
#   PLATFORMS=linux/arm/v7 ./scripts/build.sh
#   PLATFORMS=linux/amd64 TAG=dev ./scripts/build.sh
#   PLATFORMS=linux/arm64,linux/arm/v7 PUSH=1 ./scripts/build.sh
#
# For a multi-platform build docker needs a registry: set PUSH=1 (after
# `docker login`) or OUTPUT=type=oci,dest=dist/miniradius.tar.
set -eu

PLATFORMS="${PLATFORMS:-linux/arm64}"
IMAGE="${IMAGE:-miniradius}"
TAG="${TAG:-1.0.0}"
PUSH="${PUSH:-0}"
OUTPUT="${OUTPUT:-}"

if ! docker buildx version >/dev/null 2>&1; then
	echo "buildx is required: https://docs.docker.com/build/building/multi-platform/" >&2
	exit 1
fi

if [ "$PUSH" = "1" ]; then
	exec docker buildx build \
		--platform "$PLATFORMS" \
		--build-arg "PLATFORMS=$PLATFORMS" \
		-t "$IMAGE:$TAG" --push .
fi

if [ -n "$OUTPUT" ]; then
	exec docker buildx build \
		--platform "$PLATFORMS" \
		--build-arg "PLATFORMS=$PLATFORMS" \
		-t "$IMAGE:$TAG" --output "$OUTPUT" .
fi

case "$PLATFORMS" in
	*,*)
		echo "A multi-platform build cannot be loaded locally." >&2
		echo "Use PUSH=1 (registry) or OUTPUT=type=oci,dest=dist/miniradius.tar." >&2
		exit 1
		;;
esac

exec docker buildx build \
	--platform "$PLATFORMS" \
	--build-arg "PLATFORMS=$PLATFORMS" \
	-t "$IMAGE:$TAG" --load .
