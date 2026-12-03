// OpenChamber private relay — standalone Node adapter (Layer 1 of the relay protocol).
// A single long-lived process holding one RelayRoom per serverId. Same wire contract as the
// Cloudflare Worker adapter: /health, /ws (validated + host-authenticated upgrades), an
// optional signed /usage/:serverId read backed by SQLite instead of D1, encrypted shares (/p)
// and the webhook mailbox (/h), both stored as files instead of Durable Objects + R2.
//
// Configuration (env):
//   PORT            listen port (default 8788)
//   HOST            bind address (default 0.0.0.0)
//   RELAY_USAGE_DB  path to a SQLite file to enable usage accounting (optional)
//   RELAY_SHARE_DIR directory for encrypted shares (default: shares/ next to RELAY_USAGE_DB,
//                   else ./data/shares)
//   SHARE_ORIGIN    public origin for share links (optional; default: the origin the host called)
//   RELAY_HOOK_DIR  directory for the webhook mailbox (default: hooks/ next to RELAY_USAGE_DB,
//                   else ./data/hooks)
//   RELAY_HOOKS     set to "off" to turn the webhook mailbox off (/h answers 404)
//   RELAY_HOOK_MAX_MB, RELAY_HOOK_MAX_EVENTS, RELAY_HOOK_MAX_MAILBOXES
//                   relay-wide mailbox limits (default 1024 MB, 20000 events, 10000 hosts)
//   RELAY_HOOK_IDLE_DAYS
//                   days without a sync before a host's registration is dropped (default 30)
//
// Run behind a TLS-terminating reverse proxy (Caddy, Traefik, nginx) — OpenChamber hosts and
// clients connect over wss://.

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { WebSocketServer } from 'ws';
import {
  buildUsagePayload,
  deriveServerId,
  isFreshTimestamp,
  parsePublicKeyParam,
  verifySignature,
} from '../core/relay-auth';
import { COUNTER_FLUSH_MS, HEALTH_BODY } from '../core/protocol';
import { ID_PATTERN, validateWsUpgrade } from '../core/ws-query';
import { isSharePath, shareApp } from '../core/share/routes';
import { hookApp, isHookPath } from '../core/hooks/routes';
import { hookIdleMs, isHooksDisabled } from '../core/hooks/limits';
import { DEFAULT_HOOK_STORE_LIMITS, openFileHookStore, type FileHookStore } from './hook-store';
import { sendWebResponse, toWebRequest } from './http-bridge';
import { RelayRoom } from './room';
import { openFileShareStore, type FileShareStore } from './share-store';
import { openUsageStore, type UsageStore } from './usage-store';

const PORT = Number(process.env.PORT ?? 8788);
const HOST = process.env.HOST ?? '0.0.0.0';

const rooms = new Map<string, RelayRoom>();
const usageStore: UsageStore | null = process.env.RELAY_USAGE_DB
  ? openUsageStore(process.env.RELAY_USAGE_DB)
  : null;

const getRoom = (serverId: string): RelayRoom => {
  let room = rooms.get(serverId);
  if (!room) {
    room = new RelayRoom(serverId);
    rooms.set(serverId, room);
  }
  return room;
};

const SHARE_DIR = resolve(
  process.env.RELAY_SHARE_DIR ||
    (process.env.RELAY_USAGE_DB ? join(dirname(process.env.RELAY_USAGE_DB), 'shares') : join('data', 'shares')),
);
const SHARE_ORIGIN = process.env.SHARE_ORIGIN || undefined;

// A share opened or answered nudges the owner's live control socket. Only an existing room can
// have one; a share never creates a room.
const shareStore: FileShareStore | null = await openFileShareStore({
  dir: SHARE_DIR,
  nudge: (serverId, shareId) => rooms.get(serverId)?.notifyShareState(shareId),
}).catch((error: unknown) => {
  console.log(
    `[relay] encrypted shares disabled: cannot use ${SHARE_DIR} (${error instanceof Error ? error.message : 'unknown'})`,
  );
  return null;
});

const HOOKS_DISABLED = isHooksDisabled(process.env.RELAY_HOOKS);
const positiveNumber = (value: string | undefined, fallback: number): number => {
  const parsed = Number(value);
  return value !== undefined && value.trim() !== '' && Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
};
const HOOK_DIR = resolve(
  process.env.RELAY_HOOK_DIR ||
    (process.env.RELAY_USAGE_DB ? join(dirname(process.env.RELAY_USAGE_DB), 'hooks') : join('data', 'hooks')),
);

// An event that arrives nudges the owner's live control socket. Only an existing room can have
// one; an event never creates a room.
const hookStore: FileHookStore | null = HOOKS_DISABLED
  ? null
  : await openFileHookStore({
      dir: HOOK_DIR,
      nudge: (serverId) => rooms.get(serverId)?.notifyHookEvent(),
      limits: {
        maxBytes: positiveNumber(process.env.RELAY_HOOK_MAX_MB, DEFAULT_HOOK_STORE_LIMITS.maxBytes / (1024 * 1024)) * 1024 * 1024,
        maxEvents: positiveNumber(process.env.RELAY_HOOK_MAX_EVENTS, DEFAULT_HOOK_STORE_LIMITS.maxEvents),
        maxMailboxes: positiveNumber(process.env.RELAY_HOOK_MAX_MAILBOXES, DEFAULT_HOOK_STORE_LIMITS.maxMailboxes),
        idleMs: hookIdleMs(process.env.RELAY_HOOK_IDLE_DAYS),
      },
    }).catch((error: unknown) => {
      console.log(
        `[relay] webhook mailbox disabled: cannot use ${HOOK_DIR} (${error instanceof Error ? error.message : 'unknown'})`,
      );
      return null;
    });

// Periodic usage flush + empty-room eviction (the Node analogue of the DO's 60 s alarm).
const flushTimer = setInterval(() => {
  for (const [serverId, room] of rooms) {
    try {
      room.flushUsage((delta) => usageStore?.flush(serverId, delta));
    } catch (error) {
      console.log(
        `[relay] usage flush failed serverId=${serverId}: ${error instanceof Error ? error.message : 'unknown'}`,
      );
      // Keep the room and its counters for retry, even if every socket has closed.
      continue;
    }
    if (room.isEmpty()) {
      room.dispose();
      rooms.delete(serverId);
    }
  }
}, COUNTER_FLUSH_MS);
flushTimer.unref();

// ---------------------------------------------------------------------------
// HTTP routes
// ---------------------------------------------------------------------------

const sendText = (res: ServerResponse, status: number, body: string): void => {
  res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(body);
};

const sendJson = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
};

const handleUsage = async (
  serverId: string,
  params: URLSearchParams,
  res: ServerResponse,
): Promise<void> => {
  if (!usageStore) {
    sendText(res, 503, 'Usage accounting is not enabled on this relay');
    return;
  }
  if (!ID_PATTERN.test(serverId)) {
    sendText(res, 400, 'Invalid serverId');
    return;
  }
  const tsParam = params.get('ts');
  const sig = params.get('sig');
  const pkParam = params.get('pk');
  if (!tsParam || !sig || !pkParam) {
    sendText(res, 401, 'Missing auth parameters');
    return;
  }
  const ts = Number(tsParam);
  if (!isFreshTimestamp(ts)) {
    sendText(res, 401, 'Signature expired');
    return;
  }
  const jwk = parsePublicKeyParam(pkParam);
  if (!jwk) {
    sendText(res, 403, 'Invalid public key');
    return;
  }
  if ((await deriveServerId(jwk)) !== serverId) {
    sendText(res, 403, 'serverId mismatch');
    return;
  }
  if (!(await verifySignature(jwk, buildUsagePayload(ts, serverId), sig))) {
    sendText(res, 403, 'Invalid signature');
    return;
  }
  sendJson(res, 200, { serverId, usage: usageStore.readUsage(serverId) });
};

const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
  const url = new URL(req.url ?? '/', 'http://relay.local');

  if (req.method === 'GET' && url.pathname === '/health') {
    sendJson(res, 200, HEALTH_BODY);
    return;
  }
  if (req.method === 'GET' && url.pathname === '/ws') {
    sendText(res, 426, 'Expected WebSocket upgrade');
    return;
  }
  if (isSharePath(url.pathname)) {
    if (!shareStore) {
      sendText(res, 503, 'Encrypted shares are not available on this relay');
      return;
    }
    const response = await shareApp.fetch(toWebRequest(req), { shares: shareStore.backend, SHARE_ORIGIN });
    await sendWebResponse(req, res, response);
    return;
  }
  if (isHookPath(url.pathname)) {
    // Off or unavailable reads as "no mailbox here", which OpenChamber shows as direct delivery only.
    if (!hookStore) {
      sendText(res, 404, HOOKS_DISABLED ? 'The webhook mailbox is turned off on this relay' : 'The webhook mailbox is not available on this relay');
      return;
    }
    const response = await hookApp.fetch(toWebRequest(req), { hooks: hookStore.backend, admit: hookStore.admit });
    await sendWebResponse(req, res, response);
    return;
  }
  const usageMatch = /^\/usage\/([^/]+)$/.exec(url.pathname);
  if (req.method === 'GET' && usageMatch) {
    let serverId: string;
    try {
      serverId = decodeURIComponent(usageMatch[1]);
    } catch {
      sendText(res, 400, 'Invalid serverId');
      return;
    }
    await handleUsage(serverId, url.searchParams, res);
    return;
  }
  sendText(res, 404, 'Not found');
};

const server = createServer((req, res) => {
  void handleRequest(req, res).catch((error) => {
    console.log(`[relay] request failed: ${error instanceof Error ? error.message : 'unknown'}`);
    if (res.headersSent) {
      res.destroy();
      return;
    }
    sendText(res, 500, 'Internal server error');
  });
});

// ---------------------------------------------------------------------------
// WebSocket upgrades
// ---------------------------------------------------------------------------

const wss = new WebSocketServer({ noServer: true });

const rejectUpgrade = (socket: import('node:stream').Duplex, status: number, message: string): void => {
  const statusText =
    status === 400 ? 'Bad Request' : status === 401 ? 'Unauthorized' : status === 403 ? 'Forbidden' : status === 404 ? 'Not Found' : 'Bad Request';
  socket.write(
    `HTTP/1.1 ${status} ${statusText}\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(message)}\r\n\r\n${message}`,
  );
  socket.destroy();
};

server.on('upgrade', (req, socket, head) => {
  void (async () => {
    const url = new URL(req.url ?? '/', 'http://relay.local');
    // Only /ws upgrades; any other path (/h with the mailbox off included) is not found, as it is
    // for a plain request.
    if (url.pathname !== '/ws') {
      rejectUpgrade(socket, 404, 'Not found');
      return;
    }

    const verdict = await validateWsUpgrade(url.searchParams);
    if (!verdict.ok) {
      rejectUpgrade(socket, verdict.status, verdict.message);
      return;
    }
    const query = verdict.query;
    const room = getRoom(query.serverId);

    wss.handleUpgrade(req, socket, head, (ws) => {
      if (query.role === 'host-control') {
        room.connectHostControl(ws);
        return;
      }
      if (query.role === 'host-data') {
        // connectionId presence is enforced by the shared schema.
        room.connectHostData(query.connectionId as string, ws);
        return;
      }
      // client
      const connectionId =
        query.connectionId ?? `conn_${randomUUID().replace(/-/g, '').slice(0, 16)}`;
      const rejection = room.clientRejectionReason();
      if (rejection) {
        room.rejectClient(connectionId, ws, rejection);
        return;
      }
      room.connectClient(connectionId, ws);
    });
  })().catch((error) => {
    console.log(`[relay] upgrade failed: ${error instanceof Error ? error.message : 'unknown'}`);
    socket.destroy();
  });
});

server.listen(PORT, HOST, () => {
  console.log(`[relay] listening on http://${HOST}:${PORT} (ws endpoint: /ws)`);
  console.log(
    usageStore
      ? `[relay] usage accounting enabled (${process.env.RELAY_USAGE_DB})`
      : '[relay] usage accounting disabled (set RELAY_USAGE_DB to enable)',
  );
  if (shareStore) console.log(`[relay] encrypted shares stored in ${SHARE_DIR}`);
  console.log(
    hookStore
      ? `[relay] webhook mailbox stored in ${HOOK_DIR}`
      : `[relay] webhook mailbox off${HOOKS_DISABLED ? ' (RELAY_HOOKS)' : ''}`,
  );
});

// Graceful shutdown: flush usage, then exit.
const shutdown = (): void => {
  console.log('[relay] shutting down');
  clearInterval(flushTimer);
  shareStore?.close();
  hookStore?.close();
  for (const [serverId, room] of rooms) {
    try {
      room.flushUsage((delta) => usageStore?.flush(serverId, delta));
    } catch {
      // best effort on shutdown
    }
    room.dispose();
  }
  usageStore?.close();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000).unref();
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
