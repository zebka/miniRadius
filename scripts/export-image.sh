#!/bin/sh
# Export a single-platform image as a docker-loadable tar for an offline device
# (a MikroTik-adjacent ARM box, for example).
#
#   ./scripts/export-image.sh
#   PLATFORMS=linux/arm/v7 TAG=1.0.0 ./scripts/export-image.sh
#
# On the target:  docker load -i miniradius-linux-arm64.tar
set -eu

PLATFORMS="${PLATFORMS:-linux/arm64}"
IMAGE="${IMAGE:-miniradius}"
TAG="${TAG:-1.0.0}"
DEST="${DEST:-dist/miniradius-${PLATFORMS##*/}.tar}"

mkdir -p "$(dirname "$DEST")"
echo "exporting $IMAGE:$TAG for $PLATFORMS -> $DEST"
exec docker buildx build \
	--platform "$PLATFORMS" \
	--build-arg "PLATFORMS=$PLATFORMS" \
	-t "$IMAGE:$TAG" \
	--output "type=docker,dest=$DEST" .
