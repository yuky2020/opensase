# Session image for browser isolation (ADR-0059): Chromium on Xvfb, streamed as VP8 over
# WebRTC by cmd/isolation-session. One container per session, started by the isolation node
# agent with no network, a read-only root, all capabilities dropped and tmpfs for /tmp and
# /home/chrome. Rebuild every two weeks for Chromium security fixes (see
# docs/operations/isolation-nodes.md); the labels let the node report the Chromium age.
#
#   docker build -f deploy/isolation/Dockerfile \
#     --build-arg CHROMIUM_BUILT=$(date -u +%Y-%m-%dT%H:%M:%SZ) -t opensase/isolation-session:dev .
FROM golang:1.27-alpine AS build
RUN apk add --no-cache build-base pkgconf libvpx-dev libx11-dev libxext-dev libxtst-dev
WORKDIR /src
ENV CGO_ENABLED=1 GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -tags isolationsession -ldflags="-s -w" -o /out/isolation-session ./cmd/isolation-session

# The same Alpine release as the build stage: the helper links libvpx and libX11 from it.
FROM alpine:3.25
RUN apk add --no-cache chromium xvfb libvpx libx11 libxext libxtst tini nss-tools \
      font-noto font-noto-emoji font-dejavu ca-certificates \
 && adduser -D -u 1000 -h /home/chrome chrome \
 && mkdir -p /etc/chromium/policies/managed /run/opensase \
 && chromium-browser --version | sed 's/[^0-9.]//g' > /etc/opensase-chromium-version \
 && date -u +%Y-%m-%dT%H:%M:%SZ > /etc/opensase-chromium-built
COPY deploy/isolation/chromium-policies.json /etc/chromium/policies/managed/opensase.json
COPY deploy/isolation/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY --from=build /out/isolation-session /usr/local/bin/isolation-session
RUN chmod 0644 /etc/chromium/policies/managed/opensase.json && chmod 0755 /usr/local/bin/entrypoint.sh
# Set by deploy/isolation/build.sh from the two files above; the node reports them and the
# admin portal warns when the image is older than 21 days.
ARG CHROMIUM_VERSION=unknown
ARG CHROMIUM_BUILT=1970-01-01T00:00:00Z
LABEL org.opensase.chromium.version=$CHROMIUM_VERSION \
      org.opensase.chromium.built=$CHROMIUM_BUILT
# A read-only root: everything Chromium, fontconfig and Xvfb write goes to the tmpfs mounts.
ENV HOME=/home/chrome XDG_CONFIG_HOME=/tmp/.config XDG_CACHE_HOME=/tmp/.cache \
    OPENSASE_CHROMIUM=chromium-browser
USER 1000:1000
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/entrypoint.sh"]
