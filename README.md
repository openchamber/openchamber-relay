# OpenChamber Relay (self-hosted)

Run your own [OpenChamber](https://openchamber.dev) private relay — on Cloudflare, in Docker, or as a plain Node process. Your desktops, servers, and phones connect to *your* relay instead of the shared one; the traffic never touches OpenChamber-hosted infrastructure.

The relay is a thin, **stateless broker**: your OpenChamber instance dials outbound to it, your clients dial outbound to it, and it forwards the (already end-to-end-encrypted) frames between them. It **cannot read your traffic** — encryption happens between your instance and your client, not at the relay. It stores no secrets and requires none.

## Why self-host

- **Your own trust boundary.** The relay is blind either way (E2EE), but self-hosting keeps the metadata (which server ids connect, when) on infrastructure you control — including fully private networks where external services are off-limits.
- **Your own domain.** `wss://relay.example.com/ws` instead of the shared endpoint.
- **Your own quota.** Run a relay for yourself, friends, or a team without touching anyone else's limits.

## Pick a deployment

Both adapters implement the exact same wire protocol and pass the same conformance suite (`npm run smoke`).

| | Best for |
|---|---|
| [Cloudflare Workers](#option-a-cloudflare-workers) | Zero servers to run; free tier covers personal/team use; ~2 minutes |
| [Docker](#option-b-docker) | Enterprises and homelabs; fully private infrastructure |
| [Bare Node](#option-c-bare-node) | Anywhere Node ≥ 22.5 runs; no containers |

### Option A: Cloudflare Workers

You need a free [Cloudflare account](https://dash.cloudflare.com/sign-up) and [Node](https://nodejs.org) (or Bun).

```sh
git clone https://github.com/openchamber/openchamber-relay.git && cd openchamber-relay
npm install
npx wrangler login          # opens the browser once
npx wrangler deploy         # deploys the worker
```

The first deploy also creates the R2 bucket `openchamber-relay-shares` for [encrypted shares](#encrypted-shares). If your wrangler doesn't create it, run `npx wrangler r2 bucket create openchamber-relay-shares` once and deploy again.

`wrangler deploy` prints your relay URL, e.g. `https://openchamber-relay.<your-account>.workers.dev`. Your relay WebSocket endpoint is that host with `/ws` and the `wss://` scheme:

```
wss://openchamber-relay.<your-account>.workers.dev/ws
```

Check it's alive: open `https://<that-host>/health` — it should return `{"ok":true,"service":"openchamber-relay"}`.

**Custom domain:** Cloudflare dashboard → **Workers & Pages → your worker → Settings → Domains & Routes → Add → Custom domain** (the domain must be on your Cloudflare account). Your endpoint becomes `wss://relay.example.com/ws`.

**Optional usage accounting (D1):**

```sh
npx wrangler d1 create openchamber-relay
# put the printed database_id into the d1_databases block in wrangler.jsonc (uncomment it)
npx wrangler d1 migrations apply openchamber-relay --remote
npx wrangler deploy
```

### Option B: Docker

```sh
docker run -d -p 8788:8788 --name openchamber-relay \
  ghcr.io/openchamber/openchamber-relay:latest
```

Or build locally: `docker build -t openchamber-relay . && docker run -d -p 8788:8788 openchamber-relay`.

The image is rebuilt every Monday on the latest `node:24-alpine`, so Node and Alpine security patches land in `latest` within a week. To pick them up, `docker pull ghcr.io/openchamber/openchamber-relay:latest` and recreate the container. A local build, including the compose file below, gets them with `docker build --pull` or `docker compose build --pull && docker compose up -d`.

The relay listens for plain HTTP/WS on port 8788 — **terminate TLS in front of it** (OpenChamber connects over `wss://`). [`deploy/docker-compose.yml`](deploy/docker-compose.yml) is a complete production setup with Caddy doing automatic Let's Encrypt certificates:

```sh
cd deploy
RELAY_DOMAIN=relay.example.com docker compose up -d
```

Your endpoint: `wss://relay.example.com/ws`. Health: `https://relay.example.com/health`.

**Mount a volume at `/data`** (the compose file already does): [encrypted shares](#encrypted-shares) are stored in `/data/shares`, and without a volume they are lost when the container is replaced.

**Optional usage accounting (SQLite):** set `RELAY_USAGE_DB=/data/usage.sqlite`; it goes on the same volume.

This image also runs as-is on any container platform — Fly.io, Railway, Render, Kubernetes (probe `/health`).

### Option C: Bare Node

Requires Node ≥ 22.5.

```sh
git clone https://github.com/openchamber/openchamber-relay.git && cd openchamber-relay
npm install
npm start                    # listens on 0.0.0.0:8788
```

Environment: `PORT` (default 8788), `HOST` (default 0.0.0.0), `RELAY_USAGE_DB` (path to a SQLite file; enables usage accounting), `RELAY_SHARE_DIR` (where [encrypted shares](#encrypted-shares) are stored; default `shares/` next to `RELAY_USAGE_DB`, else `./data/shares`), `SHARE_ORIGIN` (optional public origin for share links). Put a TLS-terminating reverse proxy (Caddy, nginx, Traefik) in front and forward `/ws`, `/health`, `/usage/*` and `/p` with everything under it — WebSocket upgrade support required.

## Point OpenChamber at your relay

On each machine that should be reachable through your relay, set the env var before starting OpenChamber:

```sh
export OPENCHAMBER_RELAY_URL="wss://relay.example.com/ws"
```

That's all the server side needs. **Clients need no configuration** — when you enable the relay and generate a pairing QR/link in *Settings → Remote Instances*, the relay URL is embedded in it, so scanning devices automatically connect to your relay.

(If you can't set an env var in your setup, the same value can be passed to the relay enable API; the env var simply pins it and takes precedence.)

## Usage accounting (optional, both adapters)

The relay works fully without any database. With one bound (D1 on Cloudflare, SQLite elsewhere), it keeps per-server daily counters: bytes up/down, connects, peak concurrency, messages. A host can read its own usage from `GET /usage/<serverId>` (signed with its identity key). **No IPs or payloads are ever stored.**

Newer OpenChamber apps send optional `appId`, `appVersion` and `platform` fields
when connecting. Both self-hosted adapters ignore them. Older apps connect as
before, and no extra database migration or app-specific accounting is needed.
These fields do not change authentication and are not sent to OpenChamber.

## Encrypted shares

OpenChamber can send a page to someone by link and PIN: a questionnaire an agent wants a colleague to fill in, for example. The person opens the link in any browser, enters the PIN, sees the page and can send one answer back. The share goes through the relay your OpenChamber uses, so with a self-hosted relay it never leaves your infrastructure. Both adapters support it out of the box.

**The relay only stores ciphertext.** OpenChamber encrypts the page before uploading it. The key is in the link's `#fragment`, which browsers never send to a server, and the browser combines it with the PIN to decrypt. The relay keeps a hash of a value derived from the key and the PIN, enough to count wrong PINs (five, then the link locks) and nothing more. The answer is encrypted the same way. Neither the relay nor anyone who reads its storage can see a page or an answer.

Shares are cleaned up on their own: the page is deleted when the host collects the answer, withdraws the share or the share expires (at most 7 days). A small record stays a week longer so the link can say "answered" or "withdrawn" instead of "not found".

Where shares live:

| | Storage |
|---|---|
| Cloudflare | One Durable Object per share for its state, the encrypted page in the R2 bucket `openchamber-relay-shares`. `wrangler deploy` creates the bucket; as a backstop for uploads that never became a share, add a lifecycle rule: `npx wrangler r2 bucket lifecycle add openchamber-relay-shares purge-shares shares/ --expire-days 15` |
| Docker | Files in `/data/shares`. Mount a volume at `/data` |
| Node | Files in `RELAY_SHARE_DIR` (default `./data/shares`). Two files per share, written atomically; a sweep every 15 minutes removes what expired |

**Share links** use the relay's own origin by default: `https://relay.example.com/p/<id>#<key>`. To hand out links on another hostname that reaches the same relay, set `SHARE_ORIGIN=https://share.example.com` (a `vars` entry in `wrangler.jsonc`, an environment variable on Docker/Node). Behind a reverse proxy the Node adapter builds links from `X-Forwarded-Proto` and `X-Forwarded-Host`; if your proxy rewrites the host, set `SHARE_ORIGIN`.

The routes, all under `/p`:

- `POST /p`, `POST /p/states`, `POST /p/:id/close` — for the host that created the share, signed with the same identity key it uses for `/ws`.
- `GET /p/:id` (the viewer page), `GET /p/:id/status`, `POST /p/:id/open`, `POST /p/:id/answer` — for the browser, gated by the PIN.

Serve the relay at the root of its host: under a path prefix (`https://example.com/relay/ws`) share links break.

When a share is opened or answered, the relay sends `{ "type": "share-state", "shareId" }` on the host's control socket so OpenChamber picks it up right away; without one it finds out on its next poll.

## How it works (short version)

- One relay "room" per host instance, keyed by a self-certifying `serverId` (the hash of the host's public key). Hosts authenticate with a signed handshake; no accounts, no stored secrets. On Cloudflare a room is a Durable Object; on Node it's an in-memory object in a single long-lived process.
- Frames are forwarded verbatim and never parsed or logged. Confidentiality and integrity are provided end-to-end by the OpenChamber client and host, not by the relay.
- The protocol core (`src/core/`) — handshake validation, auth, accounting, the share routes, state machine and viewer — is shared; `src/cloudflare/` and `src/node/` are thin adapters over it.

**Scaling note (Node adapter):** one process holds all rooms in memory. That comfortably covers a team — the relay only forwards frames. Running multiple instances would require routing by `serverId` (sticky hashing); if you need that, open an issue.

## Development

```sh
npm run dev        # Cloudflare adapter via wrangler dev (http://127.0.0.1:8788)
npm run dev:node   # Node adapter with reload
npm run check      # typecheck both adapters
npm test           # unit, regression and share tests (Bun and Node)
npm run smoke      # conformance suite — run against either adapter:
                   #   RELAY_URL=ws://127.0.0.1:8788 npm run smoke
```

The smoke suite checks hosts and clients with and without app metadata,
including mixed old/new connections, and an encrypted share round trip. CI runs it against the Node server,
`wrangler dev`, and the Docker image on pull requests. Pushes to `main` and
`v*` tags run the same reusable CI workflow before publishing. Docker images
are published only after every check passes for that same commit. A weekly
scheduled run repeats this for `main` on a freshly pulled base image.

## License

[Functional Source License, v1.1, Apache 2.0 future](LICENSE.md) (FSL-1.1-ALv2): free to use, self-host, modify, and redistribute for anything except offering a competing commercial relay service. Each release becomes Apache 2.0 two years after publication.
