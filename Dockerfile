# zion relay container (docs/DEPLOYMENT.md). Pure C, no runtime deps
# beyond libc; CA certificates only for acquire's wss:// upstreams.
#   podman build -t zion .        (or docker build)
#   podman run -d -p 7447:7447 -v ngdata:/data zionrelay
# NG_OPT: the default avoids -march=native so the image runs on any x86-64-v2
# host; pass --build-arg NG_OPT="-O3 -march=native -flto=auto" for a
# host-tuned build.
FROM docker.io/library/debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
ARG NG_OPT="-O3 -march=x86-64-v2 -flto=auto"
RUN rm -rf build && cc -o nob nob.c && NG_OPT="$NG_OPT" ./nob linux && strip build/main

FROM docker.io/library/debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* && useradd -r -u 10001 -d /data nostr \
    && mkdir -p /data && chown nostr /data
COPY --from=build /src/build/main /usr/local/bin/zionrelay
COPY zionrelay.conf /etc/zionrelay.conf
USER nostr
WORKDIR /data
VOLUME /data
EXPOSE 7447
STOPSIGNAL SIGTERM
CMD ["sh", "-c", "if [ ! -e zionrelay.conf ]; then cp /etc/zionrelay.conf zionrelay.conf || exit 1; fi; exec zionrelay --config zionrelay.conf --port 7447"]
