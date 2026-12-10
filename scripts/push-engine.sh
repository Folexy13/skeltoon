#!/usr/bin/env bash
set -euo pipefail

TAG="${1:-v0.1.0}"
SERVICE_KEY="skeltoon-engine"
IMAGE_LOCAL="${SERVICE_KEY}:${TAG}"

echo "Building ${IMAGE_LOCAL}..."
docker build -t "${IMAGE_LOCAL}" engine/

echo "Check container registry login and push via Forge Containers CLI:"
echo "  1. Ensure repository exists (once): forge containers create"
echo "  2. Authenticate Docker with Forge Container registry (see Forge Containers docs)"
echo "  3. Tag and push ${IMAGE_LOCAL} to forge-registry.services.atlassian.com/<app-id>/${SERVICE_KEY}:${TAG}"
echo "  4. Update services[0].containers[0].tag in manifest.yml to '${TAG}'"
echo "  5. Deploy: make deploy && forge show containers -s ${SERVICE_KEY}"
