# OpenChamber Relay (self-hosted)

Run your own [OpenChamber](https://openchamber.dev) private relay — on Cloudflare, in Docker, or as a plain Node process. Your desktops, servers, and phones connect to *your* relay instead of the shared one; the traffic never touches OpenChamber-hosted infrastructure.

The relay is a thin broker: your OpenChamber instance dials outbound to it, your clients dial outbound to it, and it forwards the (already end-to-end-encrypted) frames between them. It **cannot read your traffic**: encryption happens between your instance and your client, not at the relay. It stores no secrets and requires none.

Forwarding keeps nothing. Two optional features do keep data on the relay for a while, and both keep only ciphertext the relay has no key for:

- [Encrypted shares](#encrypted-shares): a page sent by link and PIN, at most 7 days plus a week of "answered" record.
- The [webhook mailbox](#webhook-mailbox): events GitHub, Linear or another service sends to a sleeping machine's workflows, encrypted to that machine's key, at most 48 hours. `RELAY_HOOKS=off` turns it off.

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

You need a free [Cloudflare account](https://dash.cloudflare.com/sign-up) and [Node.js](https://nodejs.org) 22.19 or later to run Wrangler.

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

**Mount a volume at `/data`** (the compose file already does): [encrypted shares](#encrypted-shares) are stored in `/data/shares` and the [webhook mailbox](#webhook-mailbox) in `/data/hooks`, and without a volume they are lost when the container is replaced.

**Optional usage accounting (SQLite):** set `RELAY_USAGE_DB=/data/usage.sqlite`; it goes on the same volume.

This image also runs as-is on any container platform — Fly.io, Railway, Render, Kubernetes (probe `/health`).

### Option C: Bare Node

Requires Node ≥ 22.5.

```sh
git clone https://github.com/openchamber/openchamber-relay.git && cd openchamber-relay
npm install
npm start                    # listens on 0.0.0.0:8788
```

Environment: `PORT` (default 8788), `HOST` (default 0.0.0.0), `RELAY_USAGE_DB` (path to a SQLite file; enables usage accounting), `RELAY_SHARE_DIR` (where [encrypted shares](#encrypted-shares) are stored; default `shares/` next to `RELAY_USAGE_DB`, else `./data/shares`), `SHARE_ORIGIN` (optional public origin for share links), `RELAY_HOOK_DIR` (where the [webhook mailbox](#webhook-mailbox) keeps waiting events; default `hooks/` next to `RELAY_USAGE_DB`, else `./data/hooks`), `RELAY_HOOKS` (`off` turns the mailbox off), `RELAY_HOOK_MAX_MB`, `RELAY_HOOK_MAX_EVENTS`, `RELAY_HOOK_MAX_MAILBOXES`, `RELAY_HOOK_IDLE_DAYS` ([mailbox limits](#webhook-mailbox)). Put a TLS-terminating reverse proxy (Caddy, nginx, Traefik) in front and forward `/ws`, `/health`, `/usage/*`, and `/p` and `/h` with everything under them — WebSocket upgrade support required.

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

Forward both `/p` and `/w` to the relay:

- `POST /w` creates a read-only walkthrough. `GET /w/:id` serves the viewer. Anyone with the full public link can read it. Private links also require a six-digit PIN.
- Signed `POST /w/:id` replaces the encrypted document while keeping the URL, access mode and expiry. Walkthroughs use the same status, open and close routes as pages.

- `POST /p`, `POST /p/states`, `POST /p/:id/close` — for the host that created the share, signed with the same identity key it uses for `/ws`.
- `GET /p/:id` (the viewer page), `GET /p/:id/status`, `POST /p/:id/open`, `POST /p/:id/answer` — for the browser, gated by the PIN.

Serve the relay at the root of its host: under a path prefix (`https://example.com/relay/ws`) share links break.

When a `/p` share is opened or answered, the relay sends `{ "type": "share-state", "shareId" }` on the host's control socket so OpenChamber picks it up right away; without one it finds out on its next poll.

## Webhook mailbox

OpenChamber workflows can start on a webhook: GitHub, Sentry, Linear or any service posts an event, and a workflow runs on your machine. The machine may be asleep or offline when the event comes, so the relay holds it until the machine is back. With a self-hosted relay the events never leave your infrastructure. All adapters support it out of the box.

**What the relay keeps, and for whom.** When OpenChamber turns on a workflow with a webhook, it registers the webhook on its relay and gives the service an address there: `https://relay.example.com/h/<serverId>/<hookId>`. The hook id is random and unguessable. When an event arrives, the relay:

1. refuses it unless the machine registered that hook and has the workflow on (404, or 503 while it is paused), caps it at 1 MiB (413) and at 60 events a minute per hook, 100 waiting per hook and 1,000 events or 64 MiB waiting per machine (429);
2. encrypts the body and the sender's headers to the machine's public key (ephemeral ECDH P-256, HKDF-SHA-256, AES-256-GCM, bound to the machine, the hook and the event). Only the machine's private key, which never leaves it, can decrypt it. Connection and proxy headers (`x-forwarded-*`, `forwarded`, `via`, `cf-*`, `cookie`, `host`, `trailer`, ...) and any header the `Connection` header names are dropped first;
3. stores only that ciphertext and answers 202.

The body exists in the clear only in the relay's memory while the request is handled, after TLS ends at your proxy or at Cloudflare. It is never written unencrypted and never logged. Request URLs, the hook id included, can still appear in request logs: Cloudflare's request and invocation logs, or your reverse proxy's access log. Bodies and headers never do. The relay cannot check the service's signature, since it has no secret; the machine checks it after it decrypts the event.

What stays readable on the relay: the hook ids a machine registered, whether each one is on, the machine's public encryption key, and for each waiting event its hook, arrival time and size, plus per-minute rate counters. The machine collects waiting events as soon as it is back (the relay nudges a connected machine at once with `{ "type": "hook-event" }` on its control socket; otherwise it checks every minute) and acknowledges them, and the relay deletes them. An event not collected within **48 hours** is deleted, and the machine is told how many were dropped. A running OpenChamber syncs every minute; a machine that has not synced for **30 days** (`RELAY_HOOK_IDLE_DAYS`) loses its registration and anything still waiting, and registers again, under the same addresses, when it comes back. When a machine unregisters all its webhooks, a small record (its key and the time of its last sync) stays a few minutes, so a captured older sync cannot be replayed to register them again; then nothing about it is kept.

**Limits on Node and Docker.** Any OpenChamber key can open a mailbox, so the relay caps what all of them hold together: 1,024 MB on disk (`RELAY_HOOK_MAX_MB`), 20,000 waiting events (`RELAY_HOOK_MAX_EVENTS`) and 10,000 machines (`RELAY_HOOK_MAX_MAILBOXES`). Past them new events and new machines get 503 (`relay-full`) until room frees. Memory is bounded as well: a delivery is admitted before its body is read, with at most 32 MiB of bodies in flight across the relay and 8 deliveries waiting per machine (503 `busy` with `Retry-After` past that); the machine's own sync, collect and acknowledge calls are never held back by deliveries. With the disk full, acknowledging and expiring still delete events. On Cloudflare each mailbox is its own Durable Object and these limits are Cloudflare's.

Where the mailbox lives:

| | Storage |
|---|---|
| Cloudflare | One Durable Object per machine (`HookMailboxDurableObject`), created by the `v3` migration in `wrangler.jsonc` on `wrangler deploy`. Its alarm deletes events past 48 hours |
| Docker | Files in `/data/hooks`. Mount a volume at `/data` |
| Node | Files in `RELAY_HOOK_DIR` (default `./data/hooks`): one directory per machine, a `meta.json` index and one file per waiting event, written atomically. A sweep every 15 minutes deletes events past 48 hours (they are never handed out after 48 hours, even before the sweep) |

**Turning it off.** If you don't want the relay to hold any events, set `RELAY_HOOKS=off`: an environment variable on Docker and Node, `"vars": { "RELAY_HOOKS": "off" }` in `wrangler.jsonc` on Cloudflare. Every `/h` path then answers 404, and OpenChamber tells its users that events can only be sent straight to their machine. Events already waiting are not deleted by the switch: on Node and Docker delete the hooks directory; on Cloudflare they expire within 48 hours.

The routes, all under `/h`:

- `POST /h/:serverId/:hookId`: an event from an outside service. No auth; the hook id is the address.
- `POST /h/sync`, `POST /h/collect`, `POST /h/ack`: for the machine that owns the mailbox, signed with the same identity key it uses for `/ws`. Sync sends the full set of hooks and the current encryption key (events of hooks it no longer lists, or sealed to an older key, are deleted) and answers how many events wait and how many expired; a sync signed no later than the last one taken answers 409 (`stale-sync`). Collect hands out the oldest waiting events, at most 100 or 8 MiB per call; ack deletes them.

## How it works (short version)

- One relay "room" per host instance, keyed by a self-certifying `serverId` (the hash of the host's public key). Hosts authenticate with a signed handshake; no accounts, no stored secrets. On Cloudflare a room is a Durable Object; on Node it's an in-memory object in a single long-lived process.
- Frames are forwarded verbatim and never parsed or logged. Confidentiality and integrity are provided end-to-end by the OpenChamber client and host, not by the relay.
- The protocol core (`src/core/`) — handshake validation, auth, accounting, the share routes, state machine and viewer, the webhook mailbox and its encryption — is shared; `src/cloudflare/` and `src/node/` are thin adapters over it.

**Scaling note (Node adapter):** one process holds all rooms in memory. That comfortably covers a team — the relay only forwards frames. Running multiple instances would require routing by `serverId` (sticky hashing); if you need that, open an issue.

## Development

```sh
npm run dev        # Cloudflare adapter via wrangler dev (http://127.0.0.1:8788)
npm run dev:node   # Node adapter with reload
npm run check      # typecheck both adapters
npm test           # unit, regression, share and webhook mailbox tests (Bun and Node)
npm run smoke      # conformance suite — run against either adapter:
                   #   RELAY_URL=ws://127.0.0.1:8788 npm run smoke
```

The smoke suite checks hosts and clients with and without app metadata,
including mixed old/new connections, an encrypted share round trip and a webhook
mailbox round trip (offline delivery, nudge, collect, decrypt, ack). CI runs it against the Node server,
`wrangler dev`, and the Docker image on pull requests. Pushes to `main` and
`v*` tags run the same reusable CI workflow before publishing. Docker images
are published only after every check passes for that same commit. A weekly
scheduled run repeats this for `main` on a freshly pulled base image.

## License

[Functional Source License, v1.1, Apache 2.0 future](LICENSE.md) (FSL-1.1-ALv2): free to use, self-host, modify, and redistribute for anything except offering a competing commercial relay service. Each release becomes Apache 2.0 two years after publication.
