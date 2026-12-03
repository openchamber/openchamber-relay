# OpenChamber private relay — standalone Node adapter.
#
#   docker build -t openchamber-relay .
#   docker run -p 8788:8788 openchamber-relay
#
# Encrypted shares are stored under /data/shares and the webhook mailbox (events waiting for a
# host, encrypted to its key) under /data/hooks; mount a volume at /data so they survive a
# container replacement. RELAY_HOOKS=off turns the mailbox off. Optional usage accounting (SQLite) goes on the same volume:
#   docker run -p 8788:8788 -v relay-data:/data -e RELAY_USAGE_DB=/data/usage.sqlite openchamber-relay
#
# Terminate TLS in front of this container (Caddy/Traefik/nginx) — see deploy/docker-compose.yml.

FROM node:24-alpine

WORKDIR /app

ENV NODE_ENV=production
COPY package.json package-lock.json ./
# tsx is needed at runtime (the server runs from TypeScript sources), so install dev deps
# too despite NODE_ENV=production.
RUN npm ci --ignore-scripts --include=dev

COPY tsconfig.base.json tsconfig.node.json ./
COPY src/core ./src/core
COPY src/node ./src/node
COPY migrations ./migrations

ENV PORT=8788 HOST=0.0.0.0 RELAY_SHARE_DIR=/data/shares RELAY_HOOK_DIR=/data/hooks
EXPOSE 8788

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD wget -qO- http://127.0.0.1:8788/health || exit 1

RUN mkdir -p /data && chown node:node /data

USER node

# Exec form + single process so SIGTERM reaches the server and the usage flush runs on shutdown.
CMD ["node", "--import", "tsx", "src/node/server.ts"]
