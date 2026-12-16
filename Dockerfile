# Multi-stage build for minimal runtime image

# Stage 1: Build
# Pin base images by digest for reproducible builds.
# To update: docker pull rust:slim-bookworm && docker inspect --format='{{index .RepoDigests 0}}' rust:slim-bookworm
FROM rust:slim-bookworm@sha256:7c7d4eb4d05b7781187a327809466cfddf29753f6defdc3d19a0e291951b7a37 AS builder

WORKDIR /build

# Copy manifests and cache dependencies
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src tests && \
    echo "fn main() {}" > src/main.rs && \
    touch src/lib.rs tests/integration.rs && \
    cargo build --release --locked && \
    rm -rf src

# Copy source code and build for real
# COPY keeps file times older than the stub build, so without touch cargo ships the stub.
COPY src ./src
RUN touch src/main.rs src/lib.rs && \
    cargo build --release --locked && \
    grep -q "Starting nullpad" target/release/nullpad

# Stage 2: Runtime
# To update: docker pull debian:bookworm-slim && docker inspect --format='{{index .RepoDigests 0}}' debian:bookworm-slim
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# Install runtime dependencies and apply security updates
# curl is needed for Docker healthcheck (hits /healthz)
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/*

# Create non-root user with explicit UID 1000 (matches k8s runAsUser)
RUN groupadd -g 1000 nullpad && \
    useradd -u 1000 -g nullpad -s /bin/false nullpad

# Create app directory
WORKDIR /app

# Copy binary from builder
COPY --from=builder /build/target/release/nullpad /app/nullpad

# Copy static files, protected pages, and build-time scripts
COPY static /app/static
COPY protected /app/protected
COPY tools/update-sri.sh tools/stamp-build-version.sh /app/tools/
# update-sri.sh shells out to the shared <script>-tag parser; COPY with
# multiple file sources flattens to basenames in the destination, so this
# needs its own line to land at tools/lib/script-tags.pl as update-sri.sh
# expects (it resolves the path relative to its own parent directory).
COPY tools/lib/script-tags.pl /app/tools/lib/script-tags.pl

# Build version: pass the git commit SHA via --build-arg so the footer links
# to it on GitHub. "dev" (the default) links to the repository; anything else
# fails the build.
ARG BUILD_VERSION=dev

# Regenerate SRI hashes and stamp build version, then remove openssl
RUN apt-get update && \
    apt-get install -y --no-install-recommends openssl && \
    bash /app/tools/update-sri.sh && \
    bash /app/tools/stamp-build-version.sh "${BUILD_VERSION}" && \
    rm -rf /app/tools && \
    apt-get purge -y openssl && \
    apt-get autoremove -y && \
    rm -rf /var/lib/apt/lists/*

# Create paste storage directory
RUN mkdir -p /data/pastes

# Ensure static and protected files are world-readable and change ownership
RUN chmod -R a+rX /app/static /app/protected && chown -R nullpad:nullpad /app /data

# Switch to non-root user
USER nullpad

# Expose port
EXPOSE 3000

# Set default bind address
ENV BIND_ADDR=0.0.0.0:3000

# Run the application
CMD ["/app/nullpad"]
