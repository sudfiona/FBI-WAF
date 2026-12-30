# Multi-stage, non-root, multi-arch (linux/amd64 + linux/arm64) production Dockerfile
# Builds a static single binary embedding the 1:1 SafeLine console & rule assets.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /build
COPY src/fbiwaf/go.mod src/fbiwaf/go.sum ./
RUN go mod download

COPY src/fbiwaf/ ./
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/fbiwaf ./cmd/fbiwaf && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/hips-agent ./cmd/hips-agent

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S fbiwaf && adduser -S -G fbiwaf fbiwaf && \
    mkdir -p /etc/fbiwaf /var/lib/fbiwaf /var/log/fbiwaf && \
    chown -R fbiwaf:fbiwaf /etc/fbiwaf /var/lib/fbiwaf /var/log/fbiwaf

COPY --from=builder /out/fbiwaf /usr/local/bin/fbiwaf
COPY --from=builder /out/hips-agent /usr/local/bin/hips-agent

USER fbiwaf
WORKDIR /var/lib/fbiwaf
ENV FBIWAF_DATA_DIR=/var/lib/fbiwaf

# 8080/8443: HTTP/HTTPS Data Plane | 9443: SafeLine 1:1 Console & Control API
EXPOSE 8080 8443 9443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:9443/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/fbiwaf"]
CMD ["-config", "/etc/fbiwaf/config.json"]
