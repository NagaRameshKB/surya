# syntax=docker/dockerfile:1
# First-party images: static Go, FROM scratch, non-root, no shell. One image per binary:
#   docker build --build-arg BIN=surya-agentgw -t surya-agentgw .
# The console is embedded from the committed web/dist (no Node in the build). The trust store
# is mounted from the customer's CA bundle at runtime (SSL_CERT_FILE).
# Build image pinned by digest on the FROM line itself, so Dependabot can update it.
# Built natively and cross-compiled for the target platform (no emulation for arm64).
FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
ARG TARGETOS=linux TARGETARCH=amd64
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
ARG BIN=surya-agentgw
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -tags timetzdata -ldflags="-s -w -buildid=" -o /out/app ./cmd/${BIN} \
 && printf 'surya:x:65532:65532::/nonexistent:/sbin/nologin\n' > /out/passwd

FROM scratch
COPY --from=build /out/passwd /etc/passwd
COPY --from=build --chown=0:0 --chmod=0555 /out/app /app
USER 65532:65532
ENTRYPOINT ["/app"]
