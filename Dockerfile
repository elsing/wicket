# syntax=docker/dockerfile:1

# Go stages run on the build machine's own architecture ($BUILDPLATFORM) and
# cross-compile (CGO is off), so a multi-platform build never runs the Go
# toolchain under QEMU emulation, which was what made CI builds slow.

# ── Shared source stage ───────────────────────────────────────────────────────
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS src
WORKDIR /build
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .

# ── Agent binaries: one set for every image, so built once ────────────────────
FROM src AS agents
# Reported by agents on connect (server log "agent ready ... version").
# CI passes `git describe`; local builds show "dev".
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    mkdir /agents && \
    for t in amd64 arm64 arm; do \
      CGO_ENABLED=0 GOOS=linux GOARCH=$t GOARM=6 \
      go build -ldflags="-s -w -X main.version=$VERSION" -o /agents/wicket-agent-$t ./cmd/wicket-agent || exit 1; \
    done

# ── Server binary, cross-compiled for the target platform ─────────────────────
FROM src AS server
# Set by buildx per target platform, e.g. "linux"/"arm64".
ARG TARGETOS
ARG TARGETARCH
# templ is a go.mod tool dependency (pinned version): `go tool templ` uses it.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go tool templ generate && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -ldflags="-s -w" -o /wicket ./cmd/wicket

# ── Runtime stage ─────────────────────────────────────────────────────────────
FROM alpine:3.20

RUN apk add --no-cache \
    ca-certificates \
    wireguard-tools \
    iptables \
    ip6tables

RUN mkdir -p /data /etc/wicket /var/run/wicket

COPY --from=server /wicket /usr/local/bin/wicket
COPY --from=agents /agents/ /usr/local/share/wicket/agents/
COPY web/ /app/web/
COPY --chmod=755 entrypoint.sh /entrypoint.sh

WORKDIR /app

EXPOSE 8080
EXPOSE 51820/udp

VOLUME ["/data"]

ENTRYPOINT ["/entrypoint.sh"]
CMD ["serve", "--config", "/etc/wicket/config.yaml"]
