# Devnet-only transport probe, never a validator or a mainnet image.
# Build from the reviewed, immutable GitHub commit during an explicit Fly deployment.
FROM golang:1.26.6-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/v2-ws-probe ./cmd/v2-ws-probe
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /zephyr-v2-ws-probe ./cmd/v2-ws-probe

FROM debian:bookworm-slim
RUN groupadd -g 65532 zephyr && useradd --no-log-init -u 65532 -g 65532 -m zephyr
COPY --from=build /zephyr-v2-ws-probe /usr/local/bin/zephyr-v2-ws-probe
COPY ci/fly/entrypoint.sh /usr/local/bin/zephyr-fly-lab-entrypoint
RUN chmod 0555 /usr/local/bin/zephyr-v2-ws-probe /usr/local/bin/zephyr-fly-lab-entrypoint
USER 65532:65532
WORKDIR /tmp
ENTRYPOINT ["/usr/local/bin/zephyr-fly-lab-entrypoint"]
