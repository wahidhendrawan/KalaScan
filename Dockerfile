# ---- Stage 1: Build ----
FROM rust:1.100-slim-bookworm AS builder

WORKDIR /app

RUN apt-get update -qq && \
    apt-get install -y -qq --no-install-recommends git && \
    rm -rf /var/lib/apt/lists/*

# Cache deps
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src templates && \
    echo 'fn main() {}' > src/main.rs && \
    echo '' > src/lib.rs && \
    echo '' > src/scanner.rs && \
    echo '' > src/ai_analyzer.rs && \
    cargo build --release --locked && \
    rm -rf src

COPY build.rs ./
COPY src/ src/
COPY templates/ templates/
COPY static/ static/
COPY rules/ rules/
COPY sandbox/fakenet.py sandbox/
# openapi.yaml, templates, app.css, rules/builtin.toml and sandbox/fakenet.py
# are embedded with include_str!, so they must exist before compiling.
COPY openapi.yaml ./

RUN touch src/main.rs src/lib.rs src/scanner.rs src/ai_analyzer.rs && \
    cargo build --release --locked

# ---- Stage 2: Runtime ----
FROM debian:bookworm-slim

RUN apt-get update -qq && \
    apt-get install -y -qq --no-install-recommends ca-certificates git curl && \
    rm -rf /var/lib/apt/lists/*

# Unprivileged runtime user (UID/GID 10001). The database and scan history
# live in /data (KALASCAN_HOME), which this user owns; mount a volume there
# to keep them across containers. The server never needs root.
#
# The opt-in `--sandbox` pass drives the Docker CLI. This image does not ship
# a Docker CLI, and granting the container's user access to the host socket
# (mount /var/run/docker.sock plus --group-add for its group) is equivalent
# to host root: do it only when you mean to, see docs/web-ui-security.md.
RUN groupadd --gid 10001 kalascan && \
    useradd --uid 10001 --gid kalascan --home-dir /data \
        --shell /usr/sbin/nologin --no-create-home kalascan && \
    mkdir -p /data /app && \
    chown -R kalascan:kalascan /data /app

COPY --from=builder /app/target/release/kalascan /usr/local/bin/kalascan

WORKDIR /app
# Default to the non-root user. A volume created here is owned by the same
# uid; a host bind mount must be writable by it (or `--user` matched to it).
USER kalascan
EXPOSE 3000
# The binary defaults to loopback; inside a container the port must be
# reachable. Startup still refuses this without KALASCAN_TOKEN or users.
ENV KALASCAN_ADDR=0.0.0.0:3000 \
    KALASCAN_HOME=/data \
    HOME=/data

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -sf http://127.0.0.1:3000/healthz || exit 1

ENTRYPOINT ["kalascan"]
