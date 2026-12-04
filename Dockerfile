# Multi-stage build: V compiler in the builder, static binary in the runtime image.
FROM debian:bookworm-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    git make gcc libc6-dev ca-certificates && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/vlang/v /opt/v && make -C /opt/v

WORKDIR /src
COPY v.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY config ./config

RUN /opt/v/v -prod -cflags -O2 -o /out/vsiem cmd/vsiem

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /data vsiem

COPY --from=builder /out/vsiem /usr/local/bin/vsiem
COPY config /opt/vsiem/config

USER vsiem
WORKDIR /data
ENV VSIEM_CONFIG=/opt/vsiem/config/config.yaml
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/vsiem"]
CMD ["--config", "/opt/vsiem/config/config.yaml", "run"]
