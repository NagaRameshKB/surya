# syntax=docker/dockerfile:1
# First-party images: static Go, FROM scratch, non-root, no shell. One image per binary:
#   docker build --build-arg BIN=surya-agentgw -t surya-agentgw .
# The console is embedded from the committed web/dist (no Node in the build). The trust store
# is mounted from the customer's CA bundle at runtime (SSL_CERT_FILE).
ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f

FROM ${GO_IMAGE} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
ARG BIN=surya-agentgw
RUN go build -tags timetzdata -ldflags="-s -w -buildid=" -o /out/app ./cmd/${BIN} \
 && printf 'surya:x:65532:65532::/nonexistent:/sbin/nologin\n' > /out/passwd

FROM scratch
COPY --from=build /out/passwd /etc/passwd
COPY --from=build --chown=0:0 --chmod=0555 /out/app /app
USER 65532:65532
ENTRYPOINT ["/app"]
