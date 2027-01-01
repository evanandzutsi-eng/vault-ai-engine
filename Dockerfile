# syntax=docker/dockerfile:1

# =============================================================================
# Vault AI Engine - production image for Hugging Face Spaces (cpu-basic) / Docker
# =============================================================================

# ---------- Build stage ------------------------------------------------------
FROM debian:bookworm-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Copy only what the Release build needs (keeps the layer cache effective).
COPY CMakeLists.txt ./
COPY include ./include
COPY src ./src
COPY tests ./tests
COPY third_party ./third_party

RUN cmake -S . -B build \
        -DCMAKE_BUILD_TYPE=Release \
        -DVAULT_BUILD_TESTS=ON \
    && cmake --build build --parallel "$(nproc)" \
    && ctest --test-dir build --output-on-failure --no-tests=error

# ---------- Runtime stage ----------------------------------------------------
FROM debian:bookworm-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    VAULT_HOST=0.0.0.0 \
    PORT=8000

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 --shell /bin/bash appuser

WORKDIR /app

COPY --from=builder /src/build/vault_ai_engine /app/vault_ai_engine
COPY public ./public
COPY start.sh /app/start.sh

RUN chmod +x /app/vault_ai_engine /app/start.sh \
    && chown -R appuser:appuser /app

# Hugging Face Spaces runs containers as a non-root user; UID 1000 matches.
USER appuser

# Must match `app_port: 8000` in the README.md YAML frontmatter.
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT:-8000}/health" > /dev/null || exit 1

CMD ["/app/start.sh"]
