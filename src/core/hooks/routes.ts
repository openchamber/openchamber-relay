// HTTP routes for the webhook mailbox, shared by both adapters. Two audiences:
//
// - An outside service (GitHub, Linear, any service) posts an event to `/h/:serverId/:hookId`. No
//   auth here: the relay cannot know the service's secret, so the host checks the sender's
//   signature after it decrypts the event. The unguessable hook id, the size cap and the rate limit
//   are what the relay enforces.
// - The owning host syncs its hooks, collects waiting events and acknowledges them. Every host call
//   is signed with its relay identity (`buildHookPayload`).
//
// Storage is the adapter's: a `HookBackend` runs one mailbox call at a time per host (mailbox.ts).
// Each adapter calls `hookApp.fetch(request, { hooks, admit })` for paths under /h. `admit`, when
// given, reserves room for one delivery before its body is read (the Node adapter bounds the
// bytes and deliveries it holds in memory); host calls never go through it.

import { Hono, type Context } from 'hono';
import {
  base64UrlFromBytes,
  buildHookPayload,
  deriveServerId,
  isFreshTimestamp,
  parsePublicKeyParam,
  verifySignature,
} from '../relay-auth';
import { readLimited } from '../share/routes';
import {
  HOOK_ID_PATTERN,
  MAX_ACK_IDS,
  MAX_HOOK_BODY,
  MAX_HOOK_HEADERS_CHARS,
  MAX_HOST_JSON_BODY,
  SERVER_ID_PATTERN,
} from './limits';
import type { HookHostOp, HookReply } from './mailbox';

export type HookBackend = {
  inbound(serverId: string, hookId: string, headers: Record<string, string>, body: Uint8Array<ArrayBuffer>): Promise<HookReply>;
  // `ts` is the signed timestamp of the call; the mailbox orders syncs by it.
  host(serverId: string, op: HookHostOp, body: Record<string, unknown>, ts: number): Promise<HookReply>;
};

// Reserves room for a delivery of up to `bytes` for `serverId`. Returns the release, or null when
// the relay holds as much as it may right now.
export type HookAdmit = (serverId: string, bytes: number) => (() => void) | null;

export type HookBindings = { hooks: HookBackend; admit?: HookAdmit };

type HookContext = Context<{ Bindings: HookBindings }>;

const HEADER_TS = 'x-openchamber-ts';
const HEADER_SIG = 'x-openchamber-sig';
const HEADER_PK = 'x-openchamber-pk';

// Headers that describe the connection, a proxy or Cloudflare's edge, not the sender's event, and
// any header the `Connection` header names (hop-by-hop, RFC 9110 section 7.6.1). The rest goes to
// the host inside the encrypted event, so it can check the service's signature. The hosted relay
// (openchamber-website apps/relay/src/hooks/routes.ts) keeps the same set.
export const DROPPED_HEADERS = /^(?:cf-|mf-|x-forwarded-|x-real-ip$|true-client-ip$|forwarded$|via$|host$|connection$|keep-alive$|proxy-|te$|trailer$|transfer-encoding$|upgrade$|content-length$|accept-encoding$|cookie$|cdn-loop$|x-hook-headers$)/;

export const eventHeaders = (headers: Headers): Record<string, string> => {
  const nominated = new Set((headers.get('connection') ?? '').split(',').map((token) => token.trim().toLowerCase()).filter(Boolean));
  const kept: Record<string, string> = {};
  headers.forEach((value, name) => {
    const lower = name.toLowerCase();
    if (!DROPPED_HEADERS.test(lower) && !nominated.has(lower)) kept[lower] = value;
  });
  return kept;
};

const replyJson = ({ status, body }: HookReply): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });

const verifyHost = async (c: HookContext, body: ArrayBuffer): Promise<{ serverId: string; ts: number } | Response> => {
  const ts = Number(c.req.header(HEADER_TS));
  const sig = c.req.header(HEADER_SIG);
  const pk = c.req.header(HEADER_PK);
  if (!sig || !pk || !Number.isFinite(ts)) return c.text('Missing auth headers', 401);
  if (!isFreshTimestamp(ts)) return c.text('Signature expired', 401);
  const jwk = parsePublicKeyParam(pk);
  if (!jwk) return c.text('Invalid public key', 403);
  const serverId = await deriveServerId(jwk);
  const bodyHash = base64UrlFromBytes(await crypto.subtle.digest('SHA-256', body));
  const payload = buildHookPayload(ts, serverId, c.req.method, new URL(c.req.url).pathname, bodyHash);
  if (!(await verifySignature(jwk, payload, sig))) return c.text('Invalid signature', 403);
  return { serverId, ts };
};

const readJson = (body: ArrayBuffer): Record<string, unknown> | null => {
  try {
    const value: unknown = JSON.parse(new TextDecoder().decode(body));
    return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
};

const hostCall = (op: HookHostOp) => async (c: HookContext) => {
  const body = await readLimited(c.req.raw, MAX_HOST_JSON_BODY);
  if (!body) return c.text('Body too large', 413);
  const host = await verifyHost(c, body);
  if (host instanceof Response) return host;
  const parsed = readJson(body);
  if (!parsed) return c.text('Invalid body', 400);
  if (op === 'ack' && Array.isArray(parsed.ids) && parsed.ids.length > MAX_ACK_IDS) return c.text('Too many ids', 400);
  return replyJson(await c.env.hooks.host(host.serverId, op, parsed, host.ts));
};

export const hookApp = new Hono<{ Bindings: HookBindings }>();

hookApp.post('/h/sync', hostCall('sync'));
hookApp.post('/h/collect', hostCall('collect'));
hookApp.post('/h/ack', hostCall('ack'));

// An outside service delivers an event. Answers 202 once the encrypted event is stored.
hookApp.post('/h/:serverId/:hookId', async (c) => {
  const serverId = c.req.param('serverId');
  const hookId = c.req.param('hookId');
  if (!SERVER_ID_PATTERN.test(serverId) || !HOOK_ID_PATTERN.test(hookId)) return c.json({ error: 'unknown-hook' }, 404);
  const headers = eventHeaders(c.req.raw.headers);
  if (JSON.stringify(headers).length > MAX_HOOK_HEADERS_CHARS) return c.json({ error: 'headers-too-large' }, 431);
  // Room is reserved before the body is read: what the sender declared, else the most it may send.
  const lengthHeader = c.req.header('content-length');
  const declared = lengthHeader === undefined || lengthHeader.trim() === '' ? NaN : Number(lengthHeader);
  if (Number.isFinite(declared) && declared > MAX_HOOK_BODY) return c.json({ error: 'too-large', limit: MAX_HOOK_BODY }, 413);
  const reserve = Number.isFinite(declared) && declared >= 0 ? declared : MAX_HOOK_BODY;
  const release = c.env.admit ? c.env.admit(serverId, reserve) : () => {};
  if (!release) return c.json({ error: 'busy' }, 503, { 'retry-after': '5' });
  try {
    const body = await readLimited(c.req.raw, reserve);
    if (!body) return c.json({ error: 'too-large', limit: MAX_HOOK_BODY }, 413);
    return replyJson(await c.env.hooks.inbound(serverId, hookId, headers, new Uint8Array(body)));
  } finally {
    release();
  }
});

// Paths this module serves; adapters route only these here.
export const isHookPath = (pathname: string): boolean => pathname === '/h' || pathname.startsWith('/h/');
