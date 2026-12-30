#!/usr/bin/env bash
# Reproducible multi-architecture single-binary release builder (linux/amd64 + linux/arm64)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist/release"
mkdir -p "${OUT_DIR}"

cd "${ROOT_DIR}/src/fbiwaf"
for ARCH in amd64 arm64; do
  echo "[build] linux/${ARCH} fbiwaf + hips-agent ..."
  CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" \
    go build -trimpath -ldflags="-s -w" -o "${OUT_DIR}/fbiwaf-linux-${ARCH}" ./cmd/fbiwaf
  CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" \
    go build -trimpath -ldflags="-s -w" -o "${OUT_DIR}/hips-agent-linux-${ARCH}" ./cmd/hips-agent
done

(cd "${OUT_DIR}" && sha256sum fbiwaf-linux-* hips-agent-linux-* > SHA256SUMS.txt)
echo "[done] artifacts written to ${OUT_DIR}"
