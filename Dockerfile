# ---------- 0. Shared Debian bookworm-slim Node.js 26 base ----------
FROM debian:bookworm-slim AS node-base
ARG TARGETARCH
ARG NODE_VERSION=26.15.0
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

RUN apt-get update \
  && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl xz-utils libatomic1 \
  && apt-get clean \
  && rm -rf /var/lib/apt/lists/* \
  && case "${TARGETARCH}" in \
       amd64) NODE_ARCH="x64";   NODE_SHA256="8cca2e7a67e8e7d21ba7929638b18c5ad1c77a3229c1105b687dd1522b7c3fc6" ;; \
       arm64) NODE_ARCH="arm64"; NODE_SHA256="9e5b85bcf94d014fa1790a3215f9d72974ad5832fa9f9b9459fa01d415fd30af" ;; \
       *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
     esac \
  && curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" -o /tmp/node.tar.xz \
  && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
  && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 \
  && rm -f /tmp/node.tar.xz \
  && node -v

# ---------- 1. Build stage: install dependencies and build frontend/backend ----------
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS builder
ARG BUILDARCH
ARG NODE_VERSION=26.15.0
ARG PNPM_VERSION=12.28.0
WORKDIR /app
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

RUN apt-get update \
  && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl xz-utils libatomic1 git \
  && apt-get clean \
  && rm -rf /var/lib/apt/lists/* \
  && case "${BUILDARCH}" in \
       amd64) NODE_ARCH="x64";   NODE_SHA256="8cca2e7a67e8e7d21ba7929638b18c5ad1c77a3229c1105b687dd1522b7c3fc6" ;; \
       arm64) NODE_ARCH="arm64"; NODE_SHA256="9e5b85bcf94d014fa1790a3215f9d72974ad5832fa9f9b9459fa01d415fd30af" ;; \
       *) echo "Unsupported BUILDARCH: ${BUILDARCH}" >&2; exit 1 ;; \
     esac \
  && curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" -o /tmp/node.tar.xz \
  && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
  && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 \
  && rm -f /tmp/node.tar.xz \
  && npm install -g "pnpm@${PNPM_VERSION}" \
  && npm cache clean --force \
  && node -v && pnpm -v

COPY package.json pnpm-lock.yaml* pnpm-workspace.yaml* ./
RUN pnpm install --frozen-lockfile --prod=false

COPY . .
ARG JUSTFORWARD_VERSION=dev
ARG JUSTFORWARD_AGENT_VERSION=${JUSTFORWARD_VERSION}
RUN JUSTFORWARD_VERSION="${JUSTFORWARD_VERSION}" \
    JUSTFORWARD_AGENT_VERSION="${JUSTFORWARD_AGENT_VERSION:-$JUSTFORWARD_VERSION}" \
    pnpm build \
  && rm -rf dist/*.map client/dist/.vite

# ---------- 2. Runtime image (debian:bookworm-slim) ----------
FROM debian:bookworm-slim AS runner
WORKDIR /app
ARG JUSTFORWARD_VERSION=dev
ARG JUSTFORWARD_AGENT_VERSION=${JUSTFORWARD_VERSION}
ARG JUSTFORWARD_IMAGE=ghcr.io/retvyn/justforward
ENV NODE_ENV=production \
    PORT=54321 \
    BACKEND_PORT=54322 \
    JUSTFORWARD_PORT_MANAGEMENT=docker \
    DATABASE_CONFIG_PATH=/data/database.json \
    SQLITE_PATH=/data/justforward.db \
    JUSTFORWARD_IMAGE=$JUSTFORWARD_IMAGE \
    JUSTFORWARD_IMAGE_VERSION=$JUSTFORWARD_VERSION \
    JUSTFORWARD_AGENT_VERSION=$JUSTFORWARD_AGENT_VERSION
LABEL org.opencontainers.image.title="JustForward Panel" \
      org.opencontainers.image.description="JustForward lightweight tunnel and port forwarding panel" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version=$JUSTFORWARD_VERSION \
      org.justforward.version=$JUSTFORWARD_VERSION

RUN apt-get update \
  && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tini ca-certificates curl openssl libatomic1 libstdc++6 \
  && apt-get clean \
  && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* \
  && groupadd --system --gid 10001 justforward \
  && useradd --system --uid 10001 --gid justforward --home-dir /app --no-create-home --shell /usr/sbin/nologin justforward \
  && setpriv --version >/dev/null \
  && mkdir -p /data \
  && chown -R justforward:justforward /data

COPY --from=node-base /usr/local/bin/node /usr/local/bin/node
COPY --from=builder --chmod=0755 /app/scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

VOLUME ["/data"]

COPY --from=builder /app/dist ./dist
COPY --from=builder /app/client/dist ./client/dist
COPY --from=builder /app/LICENSE ./LICENSE
COPY --from=builder /app/package.json ./

EXPOSE 54321 54322
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS --noproxy '*' "http://127.0.0.1:${PORT:-54321}/api/database-health?probe=container" >/dev/null \
   && ( [ "${BACKEND_PORT:-54322}" = "0" ] || curl -fsS --noproxy '*' "http://127.0.0.1:${BACKEND_PORT:-54322}/api/database-health?probe=container" >/dev/null ) || exit 1
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD ["node", "dist/index.js"]
